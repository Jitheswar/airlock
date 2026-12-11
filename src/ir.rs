//! Canonical Message IR + per-provider compilation.
//!
//! The IR is provider-agnostic; each request recompiles it for the target
//! provider. That is what makes mid-session failover seamless: no history is
//! ever stored in a provider wire format. JSON is emitted with sorted keys
//! (serde_json without `preserve_order`) so the static system+tool prefix is
//! byte-stable and hits provider KV caches.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// Immutable ~120-token system prompt. Locked by test (token estimate + hash).
pub const SYSTEM_PROMPT: &str = "You have one tool: exec(code) running ES2023 JS in a sandbox with zero ambient authority. await tools.<ns>.<fn>(args) for every capability; emit findings only via text(str), media via image()/audio(), persist via store(k,v)/load(k), plan via setPlan(str). Read tool micro-signatures in the static prefix; use tools.search()/tools.describe() when the catalog is large. Errors are catchable {code,message,retryable,details}. Mutations are snapshotted and reversible. Be concise; never repeat large outputs — load() refs instead.";

/// Guided prompt variant for smaller/cheaper models (selected per-model by
/// [`crate::profiles::PromptProfile`]). Frontier models get the minimal
/// prompt above; this variant spells out the same mechanics in plainer
/// steps. Neither variant carries urgency prose or token countdowns —
/// compute depth is controlled by native API parameters only.
pub const SYSTEM_PROMPT_GUIDED: &str = "You have one tool: exec(code) running ES2023 JS in a sandbox with no direct filesystem, network, or environment access. All capabilities go through await tools.<ns>.<fn>(args). Results come back as values; errors arrive as catchable {code,message,retryable,details} objects, so wrap risky calls in try/catch and adjust from the error details. Emit findings with text(str), images with image()/audio(), saved values with store(k,v) and load(k), and a short plan with setPlan(str) when a task has several steps. Read a file before editing it; after editing, fs.edit/fs.write report a stale-file error when the file changed since your last read \u{2014} re-read it and edit again in the same script. The 1-line signatures in the prefix show argument shapes; call tools.search(q) to find tools and tools.describe(name) for fuller contracts, including caveats and edge cases. Each mutating turn is snapshotted before it runs, so git diff shows exactly what changed and /rewind can undo a turn. Prefer load() references over repeating large outputs in text(). A bounded subtask can go to tools.agent.run(prompt,schema) when that fits; direct tool calls are fine too. Each exec result ends with a timing line showing elapsed time against the run deadline and how long that exec took.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role { System, User, Assistant, Tool }

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Block {
    Text { text: String },
    Image { data_b64: String, mime: String },
    Audio { data_b64: String, mime: String },
    ToolCall { id: String, name: String, args: Value },
    ToolResult { tool_call_id: String, content: Value, #[serde(default)] is_error: bool },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Msg {
    pub role: Role,
    pub content: Vec<Block>,
}

impl Msg {
    pub fn system(text: &str) -> Self { Self { role: Role::System, content: vec![Block::Text { text: text.into() }] } }
    pub fn user(text: &str) -> Self { Self { role: Role::User, content: vec![Block::Text { text: text.into() }] } }
    pub fn assistant_text(text: &str) -> Self { Self { role: Role::Assistant, content: vec![Block::Text { text: text.into() }] } }
    pub fn tool_result(id: &str, content: Value, is_error: bool) -> Self {
        Self { role: Role::Tool, content: vec![Block::ToolResult { tool_call_id: id.into(), content, is_error }] }
    }
    pub fn to_value(&self) -> Value { serde_json::to_value(self).unwrap_or(Value::Null) }
    pub fn from_value(v: &Value) -> Option<Self> { serde_json::from_value(v.clone()).ok() }
    pub fn text_only(&self) -> String {
        self.content.iter().filter_map(|b| match b { Block::Text { text } => Some(text.as_str()), _ => None }).collect::<Vec<_>>().join("\n")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireKind { Anthropic, OpenAiCompat, Gemini }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effort { Low, Medium, High }

/// Native reasoning control, resolved per model (see `profiles`).
/// `Adaptive` lets the provider decide depth natively (Anthropic
/// `thinking:{type:"adaptive"}` + `output_config.effort`, OpenAI
/// `reasoning_effort`, Gemini dynamic thinking budget). `Off` disables
/// provider reasoning entirely. Effort *level* travels separately as
/// [`Effort`] — never as prose in the prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThinkingMode { #[default] Adaptive, Off }

impl ThinkingMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "adaptive" | "on" | "enabled" => Some(Self::Adaptive),
            "off" | "disabled" | "none" => Some(Self::Off),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str { match self { Self::Adaptive => "adaptive", Self::Off => "off" } }
}

impl Effort {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "medium" | "med" => Some(Self::Medium),
            "high" => Some(Self::High),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self { Self::Low => "low", Self::Medium => "medium", Self::High => "high" }
    }
}

/// Deterministic JSON: sorted keys, no whitespace variance.
pub fn deterministic_json(v: &Value) -> String {
    // serde_json Map is BTreeMap-backed without preserve_order; sort defensively anyway.
    fn norm(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                let mut out = Map::new();
                let mut keys: Vec<&String> = m.keys().collect();
                keys.sort();
                for k in keys { out.insert(k.clone(), norm(&m[k])); }
                Value::Object(out)
            }
            Value::Array(a) => Value::Array(a.iter().map(norm).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_string(&norm(v)).unwrap_or_else(|_| "null".into())
}

/// Static tool prefix dumped after the system prompt for cache stability.
/// `signatures` must already be sorted by caller.
pub fn static_prefix(signatures: &[String]) -> String {
    if signatures.is_empty() { return String::new(); }
    format!("TOOLS:\n{}\n", signatures.join("\n"))
}

pub struct CompileOpts {
    pub model: String,
    pub effort: Effort,
    pub thinking_mode: ThinkingMode,
    pub tool_signatures: Vec<String>, // sorted; included in static prefix
    pub max_tokens: u32,
}

/// Compile IR for one provider. The returned JSON has cache breakpoints on
/// the system block and static tool prefix (Anthropic `cache_control`;
/// other providers benefit from the byte-stable prefix itself).
pub fn compile(kind: WireKind, msgs: &[Msg], opts: &CompileOpts) -> Value {
    match kind {
        WireKind::Anthropic => compile_anthropic(msgs, opts),
        WireKind::OpenAiCompat => compile_openai(msgs, opts),
        WireKind::Gemini => compile_gemini(msgs, opts),
    }
}

fn system_and_rest(msgs: &[Msg]) -> (String, Vec<&Msg>) {
    let mut sys = String::new();
    let mut rest = Vec::new();
    for m in msgs {
        if m.role == Role::System { if !sys.is_empty() { sys.push('\n'); } sys.push_str(&m.text_only()); }
        else { rest.push(m); }
    }
    (sys, rest)
}

pub fn exec_tool_openai() -> Value {
    json!({"type":"function","function":{"name":"exec","description":SYSTEM_PROMPT_TOOL_DESC,"parameters":crate::schema::exec_tool_schema()}})
}
pub const SYSTEM_PROMPT_TOOL_DESC: &str = "Run ES2023 JavaScript in the sandbox. await tools.*(...); emit only via text()/image()/audio().";

fn compile_anthropic(msgs: &[Msg], opts: &CompileOpts) -> Value {
    let (sys, rest) = system_and_rest(msgs);
    let prefix = static_prefix(&opts.tool_signatures);
    let system = vec![
        json!({"type":"text","text":sys,"cache_control":{"type":"ephemeral"}}),
        json!({"type":"text","text":prefix,"cache_control":{"type":"ephemeral"}}),
    ];
    let mut out_msgs = Vec::new();
    for m in rest {
        let role = match m.role { Role::User | Role::Tool => "user", Role::Assistant => "assistant", Role::System => "user" };
        let mut content: Vec<Value> = Vec::new();
        for b in &m.content {
            match b {
                Block::Text { text } => content.push(json!({"type":"text","text":text})),
                Block::Image { data_b64, mime } => content.push(json!({"type":"image","source":{"type":"base64","media_type":mime,"data":data_b64}})),
                Block::Audio { .. } => content.push(json!({"type":"text","text":"[audio omitted: Anthropic wire format]"})),
                Block::ToolCall { id, name, args } => content.push(json!({"type":"tool_use","id":id,"name":name,"input":args})),
                Block::ToolResult { tool_call_id, content: c, is_error } => content.push(json!({
                    "type":"tool_result","tool_use_id":tool_call_id,
                    "content": block_text_value(c), "is_error": is_error})),
            }
        }
        out_msgs.push(json!({"role":role,"content":content}));
    }
    let mut out = json!({
        "model": opts.model,
        "system": system,
        "messages": out_msgs,
        "max_tokens": opts.max_tokens,
        "tools": [{"name":"exec","description":SYSTEM_PROMPT_TOOL_DESC,"input_schema":crate::schema::exec_tool_schema()}],
    });
    match opts.thinking_mode {
        // Native adaptive thinking; depth is set by the API parameter only.
        ThinkingMode::Adaptive => {
            out["thinking"] = json!({"type": "adaptive"});
            out["output_config"] = json!({"effort": opts.effort.as_str()});
        }
        ThinkingMode::Off => out["thinking"] = json!({"type": "disabled"}),
    }
    out
}

fn block_text_value(c: &Value) -> Value {
    match c {
        Value::String(s) => json!([{"type":"text","text":s}]),
        other => json!([{"type":"text","text":deterministic_json(other)}]),
    }
}

fn compile_openai(msgs: &[Msg], opts: &CompileOpts) -> Value {
    let (sys, rest) = system_and_rest(msgs);
    let prefix = static_prefix(&opts.tool_signatures);
    let system_text = format!("{sys}\n{prefix}");
    let mut out = vec![json!({"role":"system","content":system_text})];
    for m in rest {
        match m.role {
            Role::Assistant => {
                let mut msg = json!({"role":"assistant","content": m.text_only()});
                let calls: Vec<Value> = m.content.iter().filter_map(|b| match b {
                    Block::ToolCall { id, name, args } => Some(json!({
                        "id": id, "type":"function",
                        "function": {"name": name, "arguments": deterministic_json(args)}})),
                    _ => None,
                }).collect();
                if !calls.is_empty() { msg["tool_calls"] = Value::Array(calls); }
                out.push(msg);
            }
            Role::Tool => {
                for b in &m.content {
                    if let Block::ToolResult { tool_call_id, content, .. } = b {
                        out.push(json!({"role":"tool","tool_call_id":tool_call_id,"content":deterministic_json(content)}));
                    }
                }
            }
            _ => {
                // user: support text+image parts
                let parts: Vec<Value> = m.content.iter().map(|b| match b {
                    Block::Text { text } => json!({"type":"text","text":text}),
                    Block::Image { data_b64, mime } => json!({"type":"image_url","image_url":{"url":format!("data:{mime};base64,{data_b64}")}}),
                    _ => json!({"type":"text","text":""}),
                }).collect();
                if parts.len() == 1 && parts[0].get("type").and_then(|t| t.as_str()) == Some("text") {
                    out.push(json!({"role":"user","content":parts[0]["text"]}));
                } else {
                    out.push(json!({"role":"user","content":parts}));
                }
            }
        }
    }
    let mut body = json!({
        "model": opts.model,
        "messages": out,
        "max_tokens": opts.max_tokens,
        "tools": [exec_tool_openai()],
    });
    if opts.thinking_mode == ThinkingMode::Adaptive {
        body["reasoning_effort"] = json!(opts.effort.as_str());
    }
    body
}

fn compile_gemini(msgs: &[Msg], opts: &CompileOpts) -> Value {
    let (sys, rest) = system_and_rest(msgs);
    let prefix = static_prefix(&opts.tool_signatures);
    let mut contents = Vec::new();
    for m in rest {
        let role = match m.role { Role::Assistant => "model", _ => "user" };
        let mut parts: Vec<Value> = Vec::new();
        for b in &m.content {
            match b {
                Block::Text { text } => parts.push(json!({"text": text})),
                Block::Image { data_b64, mime } => parts.push(json!({"inlineData":{"mimeType":mime,"data":data_b64}})),
                Block::Audio { data_b64, mime } => parts.push(json!({"inlineData":{"mimeType":mime,"data":data_b64}})),
                Block::ToolCall { id, name, args } => parts.push(json!({"functionCall":{"name":name,"args":args,"id":id}})),
                Block::ToolResult { content, .. } => parts.push(json!({"functionResponse":{"name":"exec","response":{"result":content}}})),
            }
        }
        contents.push(json!({"role":role,"parts":parts}));
    }
    let think_budget = match opts.thinking_mode { ThinkingMode::Adaptive => -1, ThinkingMode::Off => 0 };
    json!({
        "systemInstruction": {"parts":[{"text": format!("{sys}\n{prefix}")}]},
        "contents": contents,
        "tools": [{"functionDeclarations":[{"name":"exec","description":SYSTEM_PROMPT_TOOL_DESC,"parameters":crate::schema::exec_tool_schema()}]}],
        "generationConfig": {"maxOutputTokens": opts.max_tokens, "thinkingConfig": {"thinkingBudget": think_budget}},
    })
}

/// Parse a provider response body back into an assistant IR message.
pub fn parse_response(kind: WireKind, body: &Value) -> Option<Msg> {
    match kind {
        WireKind::Anthropic => {
            let content = body.get("content")?.as_array()?;
            let mut blocks = Vec::new();
            for b in content {
                match b.get("type").and_then(|t| t.as_str()) {
                    Some("text") => blocks.push(Block::Text { text: b.get("text").and_then(|t| t.as_str()).unwrap_or("").into() }),
                    Some("tool_use") => blocks.push(Block::ToolCall {
                        id: b.get("id").and_then(|t| t.as_str()).unwrap_or("call_0").into(),
                        name: b.get("name").and_then(|t| t.as_str()).unwrap_or("exec").into(),
                        args: b.get("input").cloned().unwrap_or(json!({})),
                    }),
                    _ => {}
                }
            }
            Some(Msg { role: Role::Assistant, content: blocks })
        }
        WireKind::OpenAiCompat => {
            let choice = body.get("choices")?.as_array()?.first()?;
            let msg = choice.get("message")?;
            let mut blocks = Vec::new();
            if let Some(t) = msg.get("content").and_then(|c| c.as_str()) {
                if !t.is_empty() { blocks.push(Block::Text { text: t.into() }); }
            }
            if let Some(calls) = msg.get("tool_calls").and_then(|c| c.as_array()) {
                for (i, c) in calls.iter().enumerate() {
                    let f = c.get("function").cloned().unwrap_or(json!({}));
                    let args_raw = f.get("arguments").and_then(|a| a.as_str()).unwrap_or("{}");
                    let args: Value = serde_json::from_str(args_raw).unwrap_or(json!({}));
                    blocks.push(Block::ToolCall {
                        id: c.get("id").and_then(|t| t.as_str()).map(String::from).unwrap_or_else(|| format!("call_{i}")),
                        name: f.get("name").and_then(|t| t.as_str()).unwrap_or("exec").into(),
                        args,
                    });
                }
            }
            Some(Msg { role: Role::Assistant, content: blocks })
        }
        WireKind::Gemini => {
            let parts = body.get("candidates")?.as_array()?.first()?.get("content")?.get("parts")?.as_array()?;
            let mut blocks = Vec::new();
            for (i, p) in parts.iter().enumerate() {
                if let Some(t) = p.get("text").and_then(|t| t.as_str()) {
                    blocks.push(Block::Text { text: t.into() });
                }
                if let Some(fc) = p.get("functionCall") {
                    blocks.push(Block::ToolCall {
                        id: fc.get("id").and_then(|t| t.as_str()).map(String::from).unwrap_or_else(|| format!("call_{i}")),
                        name: fc.get("name").and_then(|t| t.as_str()).unwrap_or("exec").into(),
                        args: fc.get("args").cloned().unwrap_or(json!({})),
                    });
                }
            }
            Some(Msg { role: Role::Assistant, content: blocks })
        }
    }
}

pub fn extract_exec_code(msg: &Msg) -> Option<(String, String)> {
    for b in &msg.content {
        if let Block::ToolCall { id, name, args } = b {
            if name == "exec" {
                let code = args.get("code").and_then(|c| c.as_str()).unwrap_or("").to_string();
                return Some((id.clone(), code));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn system_prompt_is_locked_and_small() {
        let toks = crate::kv::est_tokens(SYSTEM_PROMPT);
        assert!(toks <= 160, "system prompt must stay ~120 tokens, got ~{toks}");
        // hash-locked: any edit must be a deliberate, reviewed change
        use sha2::Digest as _;
        let mut h = sha2::Sha256::new();
        h.update(SYSTEM_PROMPT.as_bytes());
        let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "0c732275956608c99f526fd56f1ad68c41bdce089b30bf0be97a4c813e9558a5", "system prompt changed; update hash after review");
    }
    #[test]
    fn deterministic_and_failover_compile() {
        let msgs = vec![Msg::system(SYSTEM_PROMPT), Msg::user("hi")];
        let opts = CompileOpts { model: "m".into(), effort: Effort::Low, thinking_mode: ThinkingMode::Adaptive, tool_signatures: vec!["tools.fs.read({path:string}):Promise<unknown>".into()], max_tokens: 100 };
        let a = deterministic_json(&compile(WireKind::OpenAiCompat, &msgs, &opts));
        let b = deterministic_json(&compile(WireKind::Anthropic, &msgs, &opts));
        let g = deterministic_json(&compile(WireKind::Gemini, &msgs, &opts));
        assert!(a.contains("\"name\":\"exec\"") && b.contains("cache_control") && g.contains("functionDeclarations"));
        assert_eq!(a, deterministic_json(&compile(WireKind::OpenAiCompat, &msgs, &opts)));
    }
    #[test]
    fn prompts_carry_no_urgency_or_countdowns() {
        for p in [SYSTEM_PROMPT, SYSTEM_PROMPT_GUIDED] {
            let lc = p.to_ascii_lowercase();
            for w in ["important", "critical", "be careful", "<brainstorm", "<think", "tokens remaining", "token budget left"] {
                assert!(!lc.contains(w), "prompt contains scaffolding prose {w:?}: {p}");
            }
            // bare MUST as a standalone urgency word is also stripped
            assert!(!p.split(|c: char| !c.is_ascii_alphabetic()).any(|w| w == "MUST"), "prompt contains MUST: {p}");
        }
        assert!(crate::kv::est_tokens(SYSTEM_PROMPT_GUIDED) <= 340,
            "guided prompt too large: ~{} tokens", crate::kv::est_tokens(SYSTEM_PROMPT_GUIDED));
    }

    #[test]
    fn native_thinking_modes_compile() {
        let msgs = vec![Msg::system(SYSTEM_PROMPT), Msg::user("hi")];
        let base = |tm| CompileOpts { model: "m".into(), effort: Effort::High, thinking_mode: tm, tool_signatures: vec![], max_tokens: 100 };
        let a = compile(WireKind::Anthropic, &msgs, &base(ThinkingMode::Adaptive));
        assert_eq!(a["thinking"], json!({"type": "adaptive"}));
        assert_eq!(a["output_config"]["effort"], "high");
        assert!(a.get("thinking").and_then(|t| t.get("budget_tokens")).is_none(), "legacy budget_tokens gone");
        let aoff = compile(WireKind::Anthropic, &msgs, &base(ThinkingMode::Off));
        assert_eq!(aoff["thinking"], json!({"type": "disabled"}));
        assert!(aoff.get("output_config").is_none());
        let o = compile(WireKind::OpenAiCompat, &msgs, &base(ThinkingMode::Adaptive));
        assert_eq!(o["reasoning_effort"], "high");
        let ooff = compile(WireKind::OpenAiCompat, &msgs, &base(ThinkingMode::Off));
        assert!(ooff.get("reasoning_effort").is_none());
        let g = compile(WireKind::Gemini, &msgs, &base(ThinkingMode::Adaptive));
        assert_eq!(g["generationConfig"]["thinkingConfig"]["thinkingBudget"], -1);
        let goff = compile(WireKind::Gemini, &msgs, &base(ThinkingMode::Off));
        assert_eq!(goff["generationConfig"]["thinkingConfig"]["thinkingBudget"], 0);
    }

    #[test]
    fn parse_openai_tool_call() {
        let body = json!({"choices":[{"message":{"content":"","tool_calls":[{"id":"c1","type":"function","function":{"name":"exec","arguments":"{\"code\":\"text(1)\"}"}}]}}]});
        let m = parse_response(WireKind::OpenAiCompat, &body).unwrap();
        assert_eq!(extract_exec_code(&m).unwrap().1, "text(1)");
    }

    #[test]
    fn parse_anthropic_and_gemini_tool_calls() {
        let a = json!({"content":[{"type":"text","text":"hi"},{"type":"tool_use","id":"t1","name":"exec","input":{"code":"text(1)"}}]});
        let m = parse_response(WireKind::Anthropic, &a).unwrap();
        assert_eq!(extract_exec_code(&m).unwrap(), ("t1".to_string(), "text(1)".to_string()));
        let g = json!({"candidates":[{"content":{"parts":[{"text":"x"},{"functionCall":{"name":"exec","args":{"code":"text(2)"},"id":"g1"}}]}}]});
        let m2 = parse_response(WireKind::Gemini, &g).unwrap();
        assert_eq!(extract_exec_code(&m2).unwrap().1, "text(2)");
    }
}
