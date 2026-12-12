//! Two local passes: reclaim old results, then archive a prefix at a
//! conversation boundary. No summarization request or extra inference.
use super::{history_size, Block, ContextManager, Msg, Role, SessionStore, TResult, ToolError};
use crate::context::KEEP_RECENT;
use crate::kv::Event;
use serde_json::{json, Value};

pub(super) struct Budget {
    pub window: usize,
    pub output: u32,
    soft: usize,
    hard: usize,
    prefix_bytes: usize,
    sample: Option<(usize, usize)>,
    pub plan: Option<String>,
    pub automatic: bool,
}

impl Budget {
    pub fn new(
        window: usize,
        automatic: bool,
        self_managed: bool,
        system: &str,
        signatures: &[String],
    ) -> Self {
        let output = 8192.min(window / 4);
        // Reserve at least a response plus framing, or 1/12 of a large
        // context for estimation error, tool traffic and vendor overhead.
        let reserve = window.div_ceil(12).max(output + 1024).min(window / 2);
        let hard = window - reserve;
        let soft = if self_managed {
            hard * 3 / 4
        } else {
            hard * 2 / 3
        };
        let prefix_bytes = system.len()
            + crate::ir::static_prefix(signatures).len()
            + crate::schema::exec_tool_schema().to_string().len();
        Self {
            window,
            output: output as u32,
            soft,
            hard,
            prefix_bytes,
            automatic,
            sample: None,
            plan: None,
        }
    }

    pub fn resume(&mut self, events: &[Event], model: &str) {
        self.plan = events
            .iter()
            .rev()
            .take_while(|e| e.kind != "rewind")
            .find_map(|e| e.data["result"]["plan"].as_str().map(str::to_owned));
        if let Some(last) = events.iter().rev().find(|e| e.kind == "assistant") {
            let data = &last.data;
            if data["model"] == model {
                if let (Some(bytes), Some(tokens)) = (
                    data["prompt_bytes"].as_u64(),
                    data["usage"]["input_tokens"].as_u64(),
                ) {
                    self.observe(bytes as usize, tokens);
                }
            }
        }
    }

    pub fn observe(&mut self, bytes: usize, tokens: u64) {
        if bytes != 0 && tokens != 0 {
            self.sample = Some((bytes, tokens.min(usize::MAX as u64) as usize));
        }
    }

    pub fn estimate(&self, bytes: usize) -> usize {
        // Only estimate the increment when the last request was measured.
        // Recalibrate proportionally after dropping a substantial prefix.
        match self.sample {
            Some((old, tokens)) if bytes >= old => tokens.saturating_add((bytes - old).div_ceil(3)),
            Some((old, tokens)) => tokens.saturating_mul(bytes).div_ceil(old),
            None => bytes.div_ceil(3),
        }
    }

    pub fn prepare(
        &self,
        store: &SessionStore,
        cm: &ContextManager,
        history: &mut Vec<Msg>,
        active: &mut usize,
    ) -> TResult<usize> {
        cm.apply(history);
        let mut bytes = self.prefix_bytes + prompt_size(history);
        let mut tokens = self.estimate(bytes);
        if !self.automatic || tokens < self.soft {
            return Ok(bytes);
        }
        let target = bytes.saturating_mul(self.soft * 3 / 4) / tokens;
        let count = cm.reclaim(bytes.saturating_sub(target));
        if count != 0 {
            cm.apply(history);
            store.append(
                "masking",
                json!({"masked": count, "pruned": cm.take_changes()}),
            )?;
            bytes = self.prefix_bytes + prompt_size(history);
            tokens = self.estimate(bytes);
        }
        if tokens >= self.hard {
            archive(
                store,
                cm,
                history,
                active,
                bytes.saturating_sub(target),
                self.plan.as_deref(),
            )?;
            bytes = self.prefix_bytes + prompt_size(history);
            if self.estimate(bytes) > self.window - self.output as usize {
                return Err(ToolError::new("context_limit",
                    "The active request and recent results exceed this model's window. Shorten the prompt or start a new session."));
            }
        }
        Ok(bytes)
    }

    pub fn emergency_compact(
        &self,
        store: &SessionStore,
        cm: &ContextManager,
        history: &mut Vec<Msg>,
        active: &mut usize,
    ) -> TResult<bool> {
        let before = prompt_size(history);
        let count = cm.reclaim(usize::MAX);
        if count != 0 {
            cm.apply(history);
            store.append(
                "masking",
                json!({"masked": count, "pruned": cm.take_changes()}),
            )?;
        }
        let mid = prompt_size(history);
        let goal = (mid / 2).max(1);
        archive_with_keep(store, cm, history, active, goal, self.plan.as_deref(), KEEP_RECENT)?;
        let mut after = prompt_size(history);
        if after >= before {
            archive_with_keep(store, cm, history, active, goal, self.plan.as_deref(), 1)?;
            after = prompt_size(history);
        }
        Ok(after < before)
    }
}

// Encoded images are delivered as media, not millions of tokens of base64.
fn prompt_size(messages: &[Msg]) -> usize {
    let mut size = history_size(messages);
    for block in messages.iter().flat_map(|m| &m.content) {
        let excess = |b64: &str| b64.len().saturating_sub(3 * 2048);
        match block {
            Block::ToolResult { content, .. } => {
                for media in content["media"].as_array().into_iter().flatten() {
                    if let Some(data) = media["data_b64"].as_str() {
                        size = size.saturating_sub(excess(data));
                    }
                }
            }
            Block::Image { data_b64, .. } | Block::Audio { data_b64, .. } => {
                size = size.saturating_sub(excess(data_b64));
            }
            _ => (),
        }
    }
    size
}

fn keep(msg: &Msg, index: usize, active: usize) -> bool {
    msg.role == Role::System || (index >= active && msg.role == Role::User)
}

fn archive(
    store: &SessionStore,
    cm: &ContextManager,
    history: &mut Vec<Msg>,
    active: &mut usize,
    goal: usize,
    plan: Option<&str>,
) -> TResult<()> {
    archive_with_keep(store, cm, history, active, goal, plan, KEEP_RECENT)
}

fn archive_with_keep(
    store: &SessionStore,
    cm: &ContextManager,
    history: &mut Vec<Msg>,
    active: &mut usize,
    goal: usize,
    plan: Option<&str>,
    keep_pairs: usize,
) -> TResult<()> {
    // Prefer whole previous conversations. For one very long task, also
    // fold older complete exec pairs but keep every active user/steering
    // message and the latest pairs in their original roles.
    let limit = history
        .iter()
        .enumerate()
        .skip(*active)
        .rev()
        .filter(|(_, m)| m.role == Role::Tool)
        .nth(keep_pairs.saturating_sub(1))
        .map_or(*active, |(i, _)| i.saturating_sub(1).max(*active));
    let mut cut = 0;
    let mut removed = 0;
    for (i, msg) in history[..limit].iter().enumerate() {
        if keep(msg, i, *active) {
            continue;
        }
        removed += prompt_size(std::slice::from_ref(msg));
        let boundary = if i < *active {
            i + 1 == *active || history[i + 1].role == Role::User
        } else {
            msg.role == Role::Tool
        };
        if boundary {
            cut = i + 1;
            if removed >= goal {
                break;
            }
        }
    }
    if cut == 0 {
        return Ok(());
    }
    let archived: Vec<_> = history[..cut]
        .iter()
        .enumerate()
        .filter_map(|(i, m)| (!keep(m, i, *active)).then_some(m))
        .collect();
    let tools = archived
        .iter()
        .filter(|m| {
            m.role == Role::Tool && !m.content.iter().any(|b|
        matches!(b, Block::ToolResult { content, .. } if content["interrupted"] == true)
    )
        })
        .count();
    let raw =
        serde_json::to_vec(&archived).map_err(|e| ToolError::new("context", e.to_string()))?;
    let base_hash = crate::kv::content_hash(&raw);
    let recall_hint = if raw.len() <= crate::kv::MAX_ENTRY {
        let key = format!("history/{base_hash}");
        store.kv().put_bytes(&key, &raw)?;
        format!("load({key:?})")
    } else {
        let max_chunk = crate::kv::MAX_ENTRY.saturating_sub(1024);
        let mut keys = Vec::new();
        let mut chunk: Vec<Msg> = Vec::new();
        let mut part = 0usize;
        for msg in &archived {
            chunk.push((*msg).clone());
            let encoded =
                serde_json::to_vec(&chunk).map_err(|e| ToolError::new("context", e.to_string()))?;
            if encoded.len() > max_chunk {
                if chunk.len() > 1 {
                    let last = chunk.pop().unwrap();
                    let part_bytes = serde_json::to_vec(&chunk)
                        .map_err(|e| ToolError::new("context", e.to_string()))?;
                    let key = format!("history/{base_hash}-p{part}");
                    store.kv().put_bytes(&key, &part_bytes)?;
                    keys.push(key);
                    part += 1;
                    let single_bytes = serde_json::to_vec(&last)
                        .map_err(|e| ToolError::new("context", e.to_string()))?;
                    chunk = if single_bytes.len() > max_chunk {
                        vec![Msg::assistant_text(&format!(
                            "[archived oversized message (~{} KiB) omitted from KV chunk]",
                            single_bytes.len().div_ceil(1024)
                        ))]
                    } else {
                        vec![last]
                    };
                } else {
                    chunk[0] = Msg::assistant_text(&format!(
                        "[archived oversized message (~{} KiB) omitted from KV chunk]",
                        encoded.len().div_ceil(1024)
                    ));
                }
            }
        }
        if !chunk.is_empty() {
            let part_bytes = serde_json::to_vec(&chunk)
                .map_err(|e| ToolError::new("context", e.to_string()))?;
            let key = format!("history/{base_hash}-p{part}");
            store.kv().put_bytes(&key, &part_bytes)?;
            keys.push(key);
        }
        keys.iter()
            .map(|k| format!("load({k:?})"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let notice = format!(
        "[{} earlier messages, ~{} KiB. Recall with {recall_hint}.]",
        archived.len(),
        raw.len().div_ceil(1024)
    );
    let state = summary(&archived, plan);
    let event = store.append(
        "compaction",
        json!({
            "cut":cut, "active":*active, "tools":tools, "notice":notice, "state":state,
        }),
    )?;
    cm.retire(tools);
    *active = replay(history, &event.data);
    Ok(())
}

fn summary(messages: &[&Msg], plan: Option<&str>) -> String {
    let mut state = String::from("[Earlier work]");
    if let Some(goal) = messages
        .iter()
        .rev()
        .filter(|m| m.role == Role::User)
        .map(|m| m.text_only())
        .find(|text| !text.starts_with("[steering]") && !text.contains("earlier messages,"))
    {
        state.push_str("\nPrevious request\n");
        state.push_str(&goal[..goal.floor_char_boundary(512)]);
    }
    if let Some(text) = messages
        .iter()
        .rev()
        .filter(|m| m.role == Role::Assistant)
        .map(|m| m.text_only())
        .find(|text| !text.is_empty() && !text.starts_with("[Earlier work]"))
    {
        state.push('\n');
        state.push_str(&text[..text.floor_char_boundary(768)]);
    } else if let Some(prev) = messages
        .iter()
        .rev()
        .filter(|m| m.role == Role::Assistant)
        .map(|m| m.text_only())
        .find(|text| text.starts_with("[Earlier work]"))
    {
        state.push_str("\nPrior summary\n");
        let body = prev.trim_start_matches("[Earlier work]").trim();
        state.push_str(&body[..body.floor_char_boundary(512)]);
    }
    if let Some(error) = messages
        .iter()
        .rev()
        .flat_map(|m| &m.content)
        .find_map(|b| match b {
            Block::ToolResult { content, .. } => content["command_failure"]
                .as_str()
                .or_else(|| content["error"]["code"].as_str()),
            _ => None,
        })
    {
        state.push_str("\nLast recorded failure\n");
        state.push_str(&error[..error.floor_char_boundary(160)]);
    }
    if let Some(plan) = plan {
        state.push_str("\nPlan\n");
        state.push_str(plan);
    }
    state
}

/// Rebuild the exact same prefix on resume, without resending archived messages.
pub(super) fn replay(history: &mut Vec<Msg>, data: &Value) -> usize {
    let cut = data["cut"].as_u64().unwrap_or(0) as usize;
    let active = data["active"].as_u64().unwrap_or(0) as usize;
    let (Some(notice), Some(state)) = (data["notice"].as_str(), data["state"].as_str()) else {
        return 0;
    };
    if cut == 0 || cut > history.len() || active > history.len() {
        return 0;
    }
    let mut prefix = vec![Msg::user(notice), Msg::assistant_text(state)];
    let mut start = 2 + active.saturating_sub(cut);
    for (i, msg) in history.drain(..cut).enumerate() {
        if keep(&msg, i, active) {
            if i < active {
                start += 1;
            }
            prefix.push(msg);
        }
    }
    prefix.append(history);
    *history = prefix;
    start
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::events_to_history;

    fn budget(window: usize) -> Budget {
        Budget::new(window, true, true, "system", &[])
    }

    #[test]
    fn limits_follow_the_window_response_reserve_and_actual_usage() {
        let mut large = budget(crate::context::DEFAULT_WINDOW);
        assert_eq!(large.hard, 366_666);
        assert_eq!(large.soft, 274_999);
        assert_eq!(budget(200_000).hard, 183_333);
        let small = budget(16_384);
        assert_eq!(small.output, 4096);
        assert_eq!(small.hard, 11_264);
        large.observe(800_000, 301_000);
        assert_eq!(large.estimate(803_000), 302_000);
        assert_eq!(large.estimate(400_000), 150_500);
        let content = json!({"media":[{"kind":"image","data_b64":"A".repeat(100_000)}]});
        assert!(prompt_size(&[Msg::tool_result("m", content, false)]) < 8192);
    }

    fn append_step(store: &SessionStore, turn: u64, code: &str, result: Value) {
        let msg = Msg {
            role: Role::Assistant,
            content: vec![Block::ToolCall {
                id: format!("c{turn}"),
                name: "exec".into(),
                args: json!({"code":code}),
                gemini: None,
            }],
        };
        store.append("assistant", json!({"msg":msg})).unwrap();
        store
            .append(
                "tool",
                json!({"turn":turn,"tool_call_id":format!("c{turn}"),"result":result}),
            )
            .unwrap();
    }

    #[test]
    fn cheap_pruning_can_avoid_a_hard_compaction() {
        let fixture = tempfile::tempdir().unwrap();
        let store = SessionStore::open(fixture.path(), "cheap").unwrap();
        store.append("user", json!({"text":"goal"})).unwrap();
        append_step(
            &store,
            0,
            "read",
            json!({"calls":["fs.read"], "texts":["a".repeat(48000)]}),
        );
        append_step(
            &store,
            1,
            "test",
            json!({"command_failure":"cargo test exited 1","texts":["FAILED"]}),
        );
        append_step(&store, 2, "step", json!({"texts":["recent"]}));
        append_step(&store, 3, "step", json!({"texts":["end"]}));
        let events = store.read_all().unwrap();
        let cm = ContextManager::resume(store.kv(), &events).unwrap();
        let mut history = events_to_history(&events);
        let mut active = 0;
        let b = budget(16384);
        b.prepare(&store, &cm, &mut history, &mut active).unwrap();
        assert_eq!(store.read_all().unwrap().last().unwrap().kind, "masking");
        assert_eq!(history[0].text_only(), "goal");
        assert!(history[2].to_value().to_string().contains("context/t0"));
        assert!(history[4].to_value().to_string().contains("FAILED"));
        assert_eq!(
            store.kv().get("context/t0").unwrap()["texts"][0]
                .as_str()
                .unwrap()
                .len(),
            48_000
        );
    }

    #[test]
    fn long_active_turn_keeps_instructions_plan_recent_pairs_and_recall_on_resume() {
        let fixture = tempfile::tempdir().unwrap();
        let store = SessionStore::open(fixture.path(), "compact").unwrap();
        store
            .append("user", json!({"text":"original request"}))
            .unwrap();
        append_step(
            &store,
            0,
            &"x".repeat(10_000),
            json!({"plan":"verify the parser"}),
        );
        store
            .append("steering", json!({"text":"leave docs alone"}))
            .unwrap();
        for turn in 1..=4 {
            let result = if turn == 3 {
                json!({"command_failure":"cargo test exited 101","texts":["assertion failed"]})
            } else {
                json!({"texts":["ok"]})
            };
            append_step(&store, turn, &"x".repeat(10_000), result);
        }
        let events = store.read_all().unwrap();
        let cm = ContextManager::resume(store.kv(), &events).unwrap();
        let mut history = events_to_history(&events);
        let mut active = 0;
        let mut b = budget(16384);
        b.resume(&events, "m");
        let bytes = b.prepare(&store, &cm, &mut history, &mut active).unwrap();
        assert!(b.estimate(bytes) < b.hard);
        let events = store.read_all().unwrap();
        assert_eq!(events.last().unwrap().kind, "compaction");
        let resumed = events_to_history(&events);
        assert_eq!(resumed, history);
        assert_eq!(resumed[active].text_only(), "original request");
        assert_eq!(
            resumed[active + 1].text_only(),
            "[steering] leave docs alone"
        );
        assert!(resumed[1].text_only().contains("verify the parser"));
        let marker = resumed[0].text_only();
        let key = marker.split('"').nth(1).unwrap();
        assert!(key.starts_with("history/"));
        assert!(store
            .kv()
            .get(key)
            .unwrap()
            .to_string()
            .contains(&"x".repeat(1000)));
        let recent = &resumed[resumed.len() - 4..];
        for pair in recent.as_chunks::<2>().0 {
            assert_eq!((pair[0].role, pair[1].role), (Role::Assistant, Role::Tool));
            assert_eq!(
                pair[0].to_value()["content"][0]["id"],
                pair[1].to_value()["content"][0]["tool_call_id"]
            );
        }
        assert!(recent[1]
            .to_value()
            .to_string()
            .contains("assertion failed"));
        assert_eq!(
            cm.list(),
            ContextManager::resume(store.kv(), &events).unwrap().list()
        );
        b.prepare(&store, &cm, &mut history, &mut active).unwrap();
        assert_eq!(store.read_all().unwrap().len(), events.len());
    }

    #[test]
    fn an_oversized_active_request_is_never_silently_truncated() {
        let dir = tempfile::tempdir().unwrap();
        let store = SessionStore::open(dir.path(), "active").unwrap();
        let cm = ContextManager::new(store.kv());
        let mut b = budget(8192);
        let mut messages = vec![Msg::user(&"x".repeat(50_000))];
        assert_eq!(
            b.prepare(&store, &cm, &mut messages, &mut 0)
                .unwrap_err()
                .code,
            "context_limit"
        );
        b.automatic = false;
        b.prepare(&store, &cm, &mut messages, &mut 0).unwrap();
        assert_eq!(messages[0].text_only().len(), 50_000);
        assert!(store.read_all().unwrap().is_empty());
    }

    #[test]
    fn oversized_archive_splits_across_kv_chunks_and_emergency_compacts() {
        let dir = tempfile::tempdir().unwrap();
        let store = SessionStore::open(dir.path(), "chunks").unwrap();
        store.append("user", json!({"text": "task"})).unwrap();
        // Create 4 turns where assistant scripts hold ~3.5 MiB each (> 8 MiB MAX_ENTRY combined) + 1 small latest turn.
        let big = "a".repeat(3_500_000);
        for t in 0..4 {
            append_step(&store, t, &big, json!({"texts": ["ok"]}));
        }
        append_step(&store, 4, "last", json!({"texts": ["ok"]}));
        let events = store.read_all().unwrap();
        let cm = ContextManager::resume(store.kv(), &events).unwrap();
        let mut history = events_to_history(&events);
        let mut active = 0;
        let b = budget(400_000);
        assert!(b.emergency_compact(&store, &cm, &mut history, &mut active).unwrap());
        let notice = history[0].text_only();
        assert!(notice.contains("-p0") && notice.contains("-p1"), "{notice}");
        let keys: Vec<_> = notice.split('"').filter(|s| s.starts_with("history/")).collect();
        assert!(keys.len() >= 2);
        for key in keys {
            assert!(store.kv().get(key).is_ok(), "missing chunk {key}");
        }
        // Second compaction preserves prior summary when no new assistant text exists.
        let archived_refs = [&history[0], &history[1]];
        let next = summary(&archived_refs, None);
        assert!(next.contains("Prior summary"), "{next}");
    }
}
