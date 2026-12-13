//! Canonical Message IR + per-provider compilation.
//!
//! The IR is provider-agnostic; each request recompiles it for the target
//! provider. That is what makes mid-session failover seamless: no history is
//! ever stored in a provider wire format. JSON is emitted with sorted keys
//! (serde_json without `preserve_order`) so the static system+tool prefix is
//! byte-stable and hits provider KV caches.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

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
    Thinking {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signature: Option<String>,
    },
    RedactedThinking { data: String },
    Reasoning { item: Value },
    Image { data_b64: String, mime: String },
    Audio { data_b64: String, mime: String },
    ToolCall {
        id: String, name: String, args: Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gemini: Option<GeminiCall>,
    },
    ToolResult { tool_call_id: String, content: Value, #[serde(default)] is_error: bool },
}

/// Opaque Gemini continuation data belongs to the call, never to the JS
/// arguments. Other provider compilers deliberately ignore this metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GeminiCall {
    signature: Option<String>,
    has_id: bool,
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
    pub fn has_actionable_content(&self) -> bool {
        self.content.iter().any(|b| matches!(b, Block::Text { text } if !text.is_empty()) || matches!(b, Block::ToolCall { .. }))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireKind { Anthropic, OpenAiCompat, OpenAiResponses, Gemini }

/// Compute depth requested by the orchestrator. The five levels map onto
/// each provider's native control; levels above `high` are only ever sent
/// when the model's capability matrix says the wire mode supports them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effort {
    Low,
    Medium,
    High,
    #[serde(alias = "xhigh")]
    XHigh,
    Max,
}

/// Native reasoning mode. `BetweenTools` asks the provider to defer thinking
/// until between tool calls; it is never combined with xhigh/max effort.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThinkingMode {
    #[default]
    Adaptive,
    Off,
    BetweenTools,
}

impl ThinkingMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "adaptive" | "on" | "enabled" => Some(Self::Adaptive),
            "off" | "disabled" | "none" => Some(Self::Off),
            "between_tools" | "between-tools" => Some(Self::BetweenTools),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self { Self::Adaptive => "adaptive", Self::Off => "off", Self::BetweenTools => "between_tools" }
    }
    /// Modes that an xhigh/max effort must never be paired with on the wire.
    pub fn conflicts_with_max_effort(&self) -> bool {
        matches!(self, Self::Off | Self::BetweenTools)
    }
}

impl Effort {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "medium" | "med" => Some(Self::Medium),
            "high" => Some(Self::High),
            "xhigh" | "extra_high" => Some(Self::XHigh),
            "max" | "maximum" => Some(Self::Max),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self { Self::Low => "low", Self::Medium => "medium", Self::High => "high",
            Self::XHigh => "xhigh", Self::Max => "max" }
    }
}

/// Declarative per-model capability matrix. The orchestrator emits abstract
/// intent (tier/effort/speed/steering); each provider adapter consults this
/// matrix and translates only the fields the target actually supports.
/// Unsupported fields are dropped or safely clamped — never guessed — which
/// is what keeps strict endpoints from returning HTTP 400.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderCapabilities {
    pub supports_adaptive_thinking: bool,
    pub supports_thinking_disabled: bool,
    pub supports_between_tools: bool,
    pub supports_per_message_effort: bool,
    pub supports_speed: bool,
    pub cache_safe_effort_switch: bool,
}

impl Default for ProviderCapabilities {
    /// Full native controls: preserves the historical wire shape for callers
    /// that do not supply a registry capability set (IR unit tests, mocks).
    fn default() -> Self { Self::native_full() }
}

impl ProviderCapabilities {
    pub fn none() -> Self {
        Self { supports_adaptive_thinking: false, supports_thinking_disabled: false,
            supports_between_tools: false, supports_per_message_effort: false,
            supports_speed: false, cache_safe_effort_switch: false }
    }
    /// Anthropic Claude 4.7+/5.x: adaptive thinking, per-message effort,
    /// between-tools, cache-safe effort switching. No speed or WS steering.
    pub fn claude_frontier() -> Self {
        Self { supports_adaptive_thinking: true, supports_thinking_disabled: true,
            supports_between_tools: true, supports_per_message_effort: true,
            supports_speed: false, cache_safe_effort_switch: true }
    }
    /// OpenAI Responses supports priority processing and nested reasoning controls.
    pub fn openai_responses() -> Self {
        Self { supports_adaptive_thinking: true, supports_thinking_disabled: true,
            supports_between_tools: false, supports_per_message_effort: false,
            supports_speed: true, cache_safe_effort_switch: true }
    }
    pub fn openai_chat() -> Self {
        Self { supports_adaptive_thinking: true, supports_thinking_disabled: true,
            supports_between_tools: false, supports_per_message_effort: false,
            supports_speed: false, cache_safe_effort_switch: false }
    }
    /// Grok/GLM/MiniMax/Muse and other strict OpenAI-compatible endpoints:
    /// no reasoning, speed, or steering fields may appear on the wire.
    pub fn strict_compat() -> Self { Self::none() }
    pub fn gemini() -> Self {
        Self { supports_adaptive_thinking: true, supports_thinking_disabled: true,
            ..Self::none() }
    }
    /// Full native controls (default for capability-agnostic callers).
    pub fn native_full() -> Self {
        Self { supports_adaptive_thinking: true, supports_thinking_disabled: true,
            supports_between_tools: false, supports_per_message_effort: true,
            supports_speed: false, cache_safe_effort_switch: true }
    }
    /// Effort level that is safe to emit for the requested thinking mode:
    /// disabled/between_tools must never be combined with xhigh/max (400).
    pub fn safe_effort(&self, mode: ThinkingMode, effort: Effort) -> Effort {
        if mode.conflicts_with_max_effort() && effort > Effort::High { Effort::High } else { effort }
    }
    /// Thinking mode safe to emit: fall back to adaptive when a requested
    /// mode is unsupported, or `None` when the endpoint has no native
    /// reasoning control at all (the field is then omitted entirely).
    pub fn safe_thinking(&self, mode: ThinkingMode) -> Option<ThinkingMode> {
        match mode {
            ThinkingMode::Adaptive if self.supports_adaptive_thinking => Some(mode),
            ThinkingMode::Off if self.supports_thinking_disabled => Some(mode),
            ThinkingMode::BetweenTools if self.supports_between_tools => Some(mode),
            _ if self.supports_adaptive_thinking => Some(ThinkingMode::Adaptive),
            _ => None,
        }
    }
    /// Whether dynamic per-turn effort changes can preserve the prompt cache.
    pub fn may_switch_effort(&self) -> bool { self.cache_safe_effort_switch }
}

/// Deterministic JSON: sorted keys, no whitespace variance.
pub fn deterministic_json(v: &Value) -> String {
    // serde_json uses sorted maps without preserve_order (see Cargo.toml).
    v.to_string()
}

/// Static tool prefix dumped after the system prompt for cache stability.
/// `signatures` must already be sorted by caller.
pub fn static_prefix(signatures: &[String]) -> String {
    if signatures.is_empty() { return String::new(); }
    format!("TOOLS:\n{}\n", signatures.join("\n"))
}

/// Independent latency axis. Abstract intent: adapters map it to a native
/// field only when `supports_speed` is set (OpenAI Responses); strict
/// OpenAI-compatible endpoints never see it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Speed { #[default] Standard, Fast }

impl Speed {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "standard" | "normal" => Some(Self::Standard),
            "fast" => Some(Self::Fast),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self { Self::Standard => "standard", Self::Fast => "fast" }
    }
}

#[derive(Debug, Clone)]
pub struct CompileOpts {
    pub model: String,
    pub effort: Effort,
    pub thinking_mode: ThinkingMode,
    pub tool_signatures: Vec<String>, // sorted; included in static prefix
    pub max_tokens: u32,
    /// Registry capability matrix for this exact model.
    pub caps: ProviderCapabilities,
    pub speed: Speed,

}

impl Default for CompileOpts {
    fn default() -> Self {
        Self { model: String::new(), effort: Effort::Medium, thinking_mode: ThinkingMode::Adaptive,
            tool_signatures: Vec::new(), max_tokens: 8192, caps: ProviderCapabilities::default(),
            speed: Speed::Standard }
    }
}

/// Compile IR for one provider. The returned JSON has cache breakpoints on
/// the system block and static tool prefix (Anthropic `cache_control`;
/// other providers benefit from the byte-stable prefix itself).
pub fn compile(kind: WireKind, msgs: &[Msg], opts: &CompileOpts) -> Value {
    match kind {
        WireKind::Anthropic => compile_anthropic(msgs, opts),
        WireKind::OpenAiCompat => compile_openai(msgs, opts),
        WireKind::OpenAiResponses => compile_responses(msgs, opts),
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
    let mut system = Vec::new();
    if !sys.is_empty() {
        system.push(json!({"type":"text","text":sys,"cache_control":{"type":"ephemeral"}}));
    }
    if !prefix.is_empty() {
        system.push(json!({"type":"text","text":prefix,"cache_control":{"type":"ephemeral"}}));
    }
    let mut out_msgs: Vec<Value> = Vec::new();
    for m in rest {
        let role = match m.role { Role::User | Role::Tool => "user", Role::Assistant => "assistant", Role::System => "user" };
        let mut content: Vec<Value> = Vec::new();
        for b in &m.content {
            match b {
                Block::Text { text } if !text.is_empty() => content.push(json!({"type":"text","text":text})),
                Block::Thinking { text, signature: Some(sig) } => {
                    content.push(json!({"type":"thinking","thinking":text,"signature":sig}));
                }
                Block::RedactedThinking { data } => {
                    content.push(json!({"type":"redacted_thinking","data":data}));
                }
                Block::Image { data_b64, mime } => content.push(json!({"type":"image","source":{"type":"base64","media_type":mime,"data":data_b64}})),
                Block::Audio { .. } => content.push(json!({"type":"text","text":"[audio omitted: Anthropic wire format]"})),
                Block::ToolCall { id, name, args, .. } => content.push(json!({"type":"tool_use","id":id,"name":name,"input":args})),
                Block::ToolResult { tool_call_id, content: c, is_error } => {
                    let mut parts = vec![json!({"type":"text","text":tool_result_text(c)})];
                    for (mime, data) in tool_media(c, "image") {
                        parts.push(json!({"type":"image","source":{"type":"base64","media_type":mime,"data":data}}));
                    }
                    if let Some(sig) = tool_result_signal(c) {
                        parts.push(json!({"type":"text","text":sig}));
                    }
                    content.push(json!({
                        "type":"tool_result","tool_use_id":tool_call_id,
                        "content": parts, "is_error": is_error}));
                }
                Block::Text { .. } | Block::Thinking { .. } | Block::Reasoning { .. } => {}
            }
        }
        if content.is_empty() {
            continue;
        }
        if let Some(prev) = out_msgs.last_mut().filter(|prev| prev["role"] == role) {
            if let Some(arr) = prev["content"].as_array_mut() {
                arr.extend(content);
                continue;
            }
        }
        out_msgs.push(json!({"role":role,"content":content}));
    }
    if out_msgs.first().is_some_and(|m| m["role"] == "assistant") {
        out_msgs.insert(0, json!({"role":"user","content":[{"type":"text","text":"Continue."}]}));
    }
    if let Some(last_user) = out_msgs.iter_mut().rev().find(|m| m["role"] == "user") {
        if let Some(block) = last_user["content"].as_array_mut().and_then(|arr| arr.last_mut()) {
            let cacheable = match block["type"].as_str() {
                Some("text") => block["text"].as_str().is_some_and(|s| !s.is_empty()),
                Some("tool_result" | "image") => true,
                _ => false,
            };
            if cacheable {
                block["cache_control"] = json!({"type":"ephemeral"});
            }
        }
    }
    let mut out = json!({
        "model": opts.model,
        "messages": out_msgs,
        "max_tokens": opts.max_tokens,
        "tools": [{"name":"exec","description":SYSTEM_PROMPT_TOOL_DESC,"input_schema":crate::schema::exec_tool_schema()}],
        "tool_choice": {"type": "auto", "disable_parallel_tool_use": true},
    });
    if !system.is_empty() {
        out["system"] = Value::Array(system);
    }
    // Capability-aware translation: only supported fields reach the wire.
    if let Some(mode) = opts.caps.safe_thinking(opts.thinking_mode) {
        let effort = opts.caps.safe_effort(mode, opts.effort);
        match mode {
            ThinkingMode::Adaptive => {
                out["thinking"] = json!({"type": "adaptive"});
                if opts.caps.supports_per_message_effort {
                    let level = crate::effort::supported("anthropic", &opts.model, effort, Effort::Max);
                    out["output_config"] = json!({"effort": level.as_str()});
                }
            }
            ThinkingMode::Off => { out["thinking"] = json!({"type": "disabled"}); }
            ThinkingMode::BetweenTools => {
                out["thinking"] = json!({"type": "between_tools"});
                if opts.caps.supports_per_message_effort {
                    let level = crate::effort::supported("anthropic", &opts.model, effort, Effort::Max);
                    out["output_config"] = json!({"effort": level.as_str()});
                }
            }
        }
    }
    out
}

/// Extract the dynamic footer from an exec tool-result payload.
pub fn tool_result_signal(c: &Value) -> Option<String> {
    c.get("zz_signal").and_then(|v| v.as_str()).map(str::to_string)
}

fn tool_media<'a>(value: &'a Value, kind: &'a str) -> impl Iterator<Item = (&'a str, &'a str)> {
    value["media"].as_array().into_iter().flatten().filter_map(move |media| {
        if media["kind"] != kind { return None; }
        Some((media["mime"].as_str()?, media["data_b64"].as_str()?))
    })
}

fn tool_result_metadata(value: &Value) -> Value {
    let mut copied = value.clone();
    if let Some(obj) = copied.as_object_mut() {
        let structured_error = obj.get("error").is_some_and(Value::is_object);
        // The session log retains the complete ledger for replay. On the wire
        // send its meter only once, at the cache-friendly end of the result.
        if let Some(signal @ Value::String(_)) = obj.remove("zz_signal") {
            if obj.get("status") == Some(&signal) { obj.remove("status"); }
            if let Some(Value::Array(ledger)) = obj.get_mut("ledger") {
                if ledger.last() == Some(&signal) { ledger.pop(); }
                if structured_error {
                    ledger.retain(|line| !line.as_str().is_some_and(|s| s.starts_with("[ERROR] ")));
                }
            }
            for key in ["media", "ledger", "done", "calls", "aborted_orphans", "error", "plan"] {
                if obj.get(key).is_some_and(|v| v.is_null() || v.as_array().is_some_and(Vec::is_empty)) {
                    obj.remove(key);
                }
            }
        }
        if let Some(media) = obj.get_mut("media").and_then(Value::as_array_mut) {
            for attachment in media {
                if let Some(fields) = attachment.as_object_mut() { fields.remove("data_b64"); }
            }
        }
    }
    copied
}

fn tool_result_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        _ => deterministic_json(&tool_result_metadata(value)),
    }
}

pub(crate) fn tool_result_with_footer(value: &Value) -> String {
    let mut text = tool_result_text(value);
    if let Some(footer) = tool_result_signal(value) {
        text.push('\n');
        text.push_str(&footer);
    }
    text
}

fn compile_openai(msgs: &[Msg], opts: &CompileOpts) -> Value {
    let (sys, rest) = system_and_rest(msgs);
    let prefix = static_prefix(&opts.tool_signatures);
    let system_text = format!("{sys}\n{prefix}");
    let mut out = vec![json!({"role":"system","content":system_text})];
    for m in rest {
        match m.role {
            Role::Assistant => {
                let calls: Vec<Value> = m.content.iter().filter_map(|b| match b {
                    Block::ToolCall { id, name, args, .. } => Some(json!({
                        "id": id, "type":"function",
                        "function": {"name": name, "arguments": deterministic_json(args)}})),
                    _ => None,
                }).collect();
                let text = m.text_only();
                let content = if !calls.is_empty() && text.is_empty() {
                    Value::Null
                } else {
                    json!(text)
                };
                let mut msg = json!({"role":"assistant","content": content});
                if !calls.is_empty() { msg["tool_calls"] = Value::Array(calls); }
                out.push(msg);
            }
            Role::Tool => {
                let mut images = Vec::new();
                for block in &m.content {
                    if let Block::ToolResult { tool_call_id, content, .. } = block {
                        out.push(json!({"role":"tool","tool_call_id":tool_call_id,"content":tool_result_with_footer(content)}));
                        for (mime, data) in tool_media(content, "image") {
                            images.push(json!({"type":"image_url","image_url":{"url":format!("data:{mime};base64,{data}")}}));
                        }
                    }
                }
                if !images.is_empty() {
                    images.insert(0, json!({"type":"text","text":"Image attachments from the preceding tool output."}));
                    out.push(json!({"role":"user","content":images}));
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
    let m_lc = opts.model.to_ascii_lowercase();
    if opts.caps.supports_adaptive_thinking || m_lc.starts_with("gpt-4") {
        body["parallel_tool_calls"] = json!(false);
    }
    if opts.caps.supports_adaptive_thinking {
        let effort = opts.caps.safe_effort(opts.thinking_mode, opts.effort).min(Effort::High);
        let is_o_series = m_lc.starts_with("o1") || m_lc.starts_with("o3") || m_lc.starts_with("o4");
        if opts.thinking_mode == ThinkingMode::Off {
            if !is_o_series {
                body["reasoning_effort"] = json!("minimal");
            }
        } else {
            body["reasoning_effort"] = json!(effort.as_str());
        }
        body.as_object_mut().expect("request body is an object").remove("max_tokens");
        body["max_completion_tokens"] = json!(opts.max_tokens);
    }
    body
}

fn compile_responses(msgs: &[Msg], opts: &CompileOpts) -> Value {
    let (system, history) = system_and_rest(msgs);
    let mut input = Vec::new();
    for msg in history {
        let role = if msg.role == Role::Assistant { "assistant" } else { "user" };
        for block in &msg.content {
            match block {
                Block::Text { text } if !text.is_empty() => input.push(json!({"role":role,"content":text})),
                Block::Reasoning { item } => input.push(item.clone()),
                Block::Image { data_b64, mime } if role == "user" => input.push(json!({
                    "role":"user", "content":[{"type":"input_image","image_url":format!("data:{mime};base64,{data_b64}"),"detail":"auto"}]
                })),
                Block::ToolCall { id, name, args, .. } => input.push(json!({
                    "type":"function_call","call_id":id,"name":name,"arguments":deterministic_json(args)
                })),
                Block::ToolResult { tool_call_id, content, .. } => {
                    let text = tool_result_with_footer(content);
                    let mut items = tool_media(content, "image").map(|(mime, data)| json!({
                        "type":"input_image","image_url":format!("data:{mime};base64,{data}"),"detail":"auto"
                    })).collect::<Vec<_>>();
                    let output = if items.is_empty() { json!(text) } else {
                        items.push(json!({"type":"input_text","text":text}));
                        Value::Array(items)
                    };
                    input.push(json!({"type":"function_call_output","call_id":tool_call_id,"output":output}));
                }
                _ => {}
            }
        }
    }
    let mut body = json!({
        "model": opts.model,
        "instructions": format!("{system}\n{}", static_prefix(&opts.tool_signatures)),
        "input": input,
        "max_output_tokens": opts.max_tokens,
        "store": false,
        "parallel_tool_calls": false,
        "tools": [{
            "type":"function","name":"exec","description":SYSTEM_PROMPT_TOOL_DESC,
            "parameters": crate::schema::exec_tool_schema(), "strict": false
        }],
    });
    if opts.caps.supports_adaptive_thinking {
        let effort = crate::effort::supported("openai", &opts.model, opts.caps.safe_effort(opts.thinking_mode, opts.effort), Effort::XHigh);
        body["reasoning"] = json!({"effort": if opts.thinking_mode == ThinkingMode::Off { "low" } else { effort.as_str() }});
        if opts.thinking_mode != ThinkingMode::Off {
            body["include"] = json!(["reasoning.encrypted_content"]);
        }
    }
    if opts.caps.supports_speed && opts.speed == Speed::Fast {
        body["service_tier"] = json!("priority");
    }
    body
}

fn compile_gemini(msgs: &[Msg], opts: &CompileOpts) -> Value {
    let (sys, rest) = system_and_rest(msgs);
    let prefix = static_prefix(&opts.tool_signatures);
    let mut contents: Vec<Value> = Vec::new();
    let mut local_id = None;
    for m in rest {
        let role = match m.role { Role::Assistant => "model", _ => "user" };
        let mut parts: Vec<Value> = Vec::new();
        for b in &m.content {
            match b {
                Block::Text { text } if !text.is_empty() => parts.push(json!({"text": text})),
                Block::Image { data_b64, mime } => parts.push(json!({"inlineData":{"mimeType":mime,"data":data_b64}})),
                Block::Audio { data_b64, mime } => parts.push(json!({"inlineData":{"mimeType":mime,"data":data_b64}})),
                Block::ToolCall { id, name, args, gemini } => {
                    let mut part = json!({"functionCall":{"name":name,"args":args}});
                    if gemini.as_ref().is_some_and(|call| call.has_id) {
                        part["functionCall"]["id"] = json!(id);
                    } else {
                        local_id = Some(id);
                    }
                    if let Some(sig) = gemini.as_ref().and_then(|call| call.signature.as_ref()) {
                        part["thoughtSignature"] = json!(sig);
                    }
                    parts.push(part);
                }
                Block::ToolResult { tool_call_id, content, .. } => {
                    let mut resp = json!({"result": tool_result_metadata(content)});
                    if let Some(sig) = tool_result_signal(content) { resp["signal"] = json!(sig); }
                    let mut part = json!({"functionResponse":{"name":"exec","response":resp}});
                    if local_id.take() != Some(tool_call_id) { part["functionResponse"]["id"] = json!(tool_call_id); }
                    parts.push(part);
                    for kind in ["image", "audio"] {
                        for (mime, data) in tool_media(content, kind) {
                            parts.push(json!({"inlineData":{"mimeType":mime,"data":data}}));
                        }
                    }
                }
                Block::Text { .. } | Block::Thinking { .. } | Block::RedactedThinking { .. } | Block::Reasoning { .. } => {}
            }
        }
        if parts.is_empty() {
            continue;
        }
        if let Some(prev) = contents.last_mut().filter(|prev| prev["role"] == role) {
            if let Some(arr) = prev["parts"].as_array_mut() {
                arr.extend(parts);
                continue;
            }
        }
        contents.push(json!({"role":role,"parts":parts}));
    }
    if contents.first().is_some_and(|c| c["role"] == "model") {
        contents.insert(0, json!({"role":"user","parts":[{"text":"Continue."}]}));
    }
    let m_lc = opts.model.to_ascii_lowercase();
    let mut gen_cfg = json!({"maxOutputTokens": opts.max_tokens});
    if opts.caps.supports_adaptive_thinking
        && !m_lc.starts_with("gemma-")
        && !m_lc.starts_with("gemini-1.5-")
    {
        let level = crate::effort::supported("gemini", &opts.model, opts.effort, Effort::High);
        let off = opts.caps.safe_thinking(opts.thinking_mode) == Some(ThinkingMode::Off);
        let thinking = if m_lc.starts_with("gemini-3") || m_lc.starts_with("gemini-4") {
            let level = if off { Effort::Low } else { level };
            json!({"thinkingLevel": level.as_str().to_ascii_uppercase()})
        } else if m_lc.starts_with("gemini-2.5-") {
            // Stay below maxOutputTokens to leave room for the answer. Pro
            // requires at least 128 thinking tokens even at its minimum setting.
            let budget: u32 = match (off, level) {
                (true, _) if m_lc.starts_with("gemini-2.5-pro") => 128,
                (true, _) => 0,
                (_, Effort::Low) => 512,
                (_, Effort::Medium) => 2048,
                _ => 6144,
            };
            let cap = opts.max_tokens.saturating_sub(1);
            let budget = if cap == 0 { 0 } else { budget.min(cap) };
            json!({"thinkingBudget": budget})
        } else {
            json!({"thinkingBudget": if off { 0 } else { -1 }})
        };
        gen_cfg["thinkingConfig"] = thinking;
    }
    let sys_text = if prefix.is_empty() { sys } else if sys.is_empty() { prefix } else { format!("{sys}\n{prefix}") };
    json!({
        "systemInstruction": {"parts":[{"text": sys_text}]},
        "contents": contents,
        "tools": [{"functionDeclarations":[{"name":"exec","description":SYSTEM_PROMPT_TOOL_DESC,"parametersJsonSchema":crate::schema::exec_tool_schema()}]}],
        "generationConfig": gen_cfg,
    })
}

pub fn is_truncated(kind: WireKind, body: &Value) -> bool {
    match kind {
        WireKind::Anthropic => body["stop_reason"].as_str() == Some("max_tokens"),
        WireKind::OpenAiCompat => body["choices"][0]["finish_reason"].as_str() == Some("length"),
        WireKind::OpenAiResponses => {
            body["status"].as_str() == Some("incomplete")
                && body["incomplete_details"]["reason"].as_str() == Some("max_output_tokens")
        }
        WireKind::Gemini => body["candidates"][0]["finishReason"].as_str() == Some("MAX_TOKENS"),
    }
}

/// Parse a provider response body back into an assistant IR message.
pub fn parse_response(kind: WireKind, body: &Value) -> Option<Msg> {
    match kind {
        WireKind::Anthropic => {
            let content = body.get("content")?.as_array()?;
            let mut blocks = Vec::new();
            for b in content {
                match b.get("type").and_then(|t| t.as_str()) {
                    Some("text") => {
                        let text = b.get("text").and_then(|t| t.as_str()).unwrap_or("");
                        if !text.is_empty() {
                            blocks.push(Block::Text { text: text.into() });
                        }
                    }
                    Some("thinking") => {
                        let text = b.get("thinking").and_then(|t| t.as_str()).unwrap_or("").into();
                        let signature = b.get("signature").and_then(|s| s.as_str()).map(str::to_owned);
                        blocks.push(Block::Thinking { text, signature });
                    }
                    Some("redacted_thinking") => {
                        if let Some(data) = b.get("data").and_then(|d| d.as_str()) {
                            blocks.push(Block::RedactedThinking { data: data.into() });
                        }
                    }
                    Some("tool_use") => blocks.push(Block::ToolCall {
                        gemini: None,
                        id: b.get("id").and_then(|t| t.as_str()).unwrap_or("call_0").into(),
                        name: b["name"].as_str()?.into(),
                        args: b.get("input").cloned().unwrap_or(json!({})),
                    }),
                    _ => {}
                }
            }
            (!blocks.is_empty()).then_some(Msg { role: Role::Assistant, content: blocks })
        }
        WireKind::OpenAiCompat => {
            let choice = body.get("choices")?.as_array()?.first()?;
            let msg = choice.get("message")?;
            let mut blocks = Vec::new();
            if let Some(t) = msg.get("content").and_then(|c| c.as_str()) {
                if !t.is_empty() { blocks.push(Block::Text { text: t.into() }); }
            }
            if let Some(r) = msg.get("refusal").and_then(|c| c.as_str()) {
                if !r.is_empty() { blocks.push(Block::Text { text: r.into() }); }
            }
            if let Some(calls) = msg.get("tool_calls").and_then(|c| c.as_array()) {
                for (i, c) in calls.iter().enumerate() {
                    let f = c.get("function").cloned().unwrap_or(json!({}));
                    let args: Value = serde_json::from_str(f["arguments"].as_str()?).ok()?;
                    blocks.push(Block::ToolCall {
                        gemini: None,
                        id: c.get("id").and_then(|t| t.as_str()).map(String::from).unwrap_or_else(|| format!("call_{i}")),
                        name: f["name"].as_str()?.into(),
                        args,
                    });
                }
            }
            Some(Msg { role: Role::Assistant, content: blocks })
        }
        WireKind::OpenAiResponses => {
            let mut blocks = Vec::new();
            let mut actionable = false;
            for item in body["output"].as_array()? {
                match item["type"].as_str() {
                    Some("reasoning") if !item["encrypted_content"].is_null() => {
                        blocks.push(Block::Reasoning { item: item.clone() });
                    }
                    Some("message") => {
                        for part in item["content"].as_array().into_iter().flatten() {
                            if let Some(text) = part["text"].as_str().or_else(|| part["refusal"].as_str()) {
                                if !text.is_empty() {
                                    actionable = true;
                                    blocks.push(Block::Text { text: text.into() });
                                }
                            }
                        }
                    }
                    Some("function_call") => {
                        actionable = true;
                        blocks.push(Block::ToolCall {
                            gemini: None,
                            id: item["call_id"].as_str()?.to_owned(),
                            name: item["name"].as_str()?.to_owned(),
                            args: serde_json::from_str(item["arguments"].as_str()?).ok()?,
                        });
                    }
                    _ => {}
                }
            }
            actionable.then_some(Msg { role: Role::Assistant, content: blocks })
        }
        WireKind::Gemini => {
            let parts = body.get("candidates")?.as_array()?.first()?.get("content")?.get("parts")?.as_array()?;
            let mut blocks = Vec::new();
            for p in parts {
                if p["thought"] == true { continue; }
                if let Some(t) = p.get("text").and_then(|t| t.as_str()).filter(|t| !t.is_empty()) {
                    blocks.push(Block::Text { text: t.into() });
                }
                if let Some(fc) = p.get("functionCall") {
                    let native_id = fc.get("id").and_then(Value::as_str);
                    let id = match native_id {
                        Some(id) => id.to_owned(),
                        None => format!("call_{:016x}", getrandom::u64().ok()?),
                    };
                    blocks.push(Block::ToolCall {
                        gemini: Some(GeminiCall {
                            signature: p["thoughtSignature"].as_str().map(str::to_owned),
                            has_id: native_id.is_some(),
                        }),
                        id,
                        name: fc["name"].as_str()?.into(),
                        args: fc.get("args").cloned().unwrap_or(json!({})),
                    });
                }
            }
            Some(Msg { role: Role::Assistant, content: blocks })
        }
    }
}

pub fn extract_exec_code(msg: &Msg) -> crate::TResult<Option<(String, String)>> {
    let mut calls = msg.content.iter().filter_map(|block| match block {
        Block::ToolCall { id, name, args, .. } => Some((id, name, args)),
        _ => None,
    });
    let Some((id, name, args)) = calls.next() else { return Ok(None); };
    let invalid = |message| crate::ToolError::new("invalid_tool_call", message);
    if calls.next().is_some() { return Err(invalid("the provider returned more than one exec call in a turn")); }
    if name != "exec" { return Err(invalid("the provider requested a tool other than exec")); }
    if !args.as_object().is_some_and(|fields| fields.len() == 1) {
        return Err(invalid("exec requires exactly one code field"));
    }
    let code = args["code"].as_str().ok_or_else(|| invalid("the exec call is missing its code string"))?;
    Ok(Some((id.clone(), code.to_owned())))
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
        let opts = CompileOpts { model: "m".into(), effort: Effort::Low, thinking_mode: ThinkingMode::Adaptive, tool_signatures: vec!["tools.fs.read({path:string}):Promise<unknown>".into()], max_tokens: 100, ..Default::default() };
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
        let base = |tm| CompileOpts { model: "m".into(), effort: Effort::High, thinking_mode: tm, tool_signatures: vec![], max_tokens: 100, ..Default::default() };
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
        assert_eq!(ooff["reasoning_effort"], "minimal");
        let g = compile(WireKind::Gemini, &msgs, &base(ThinkingMode::Adaptive));
        assert_eq!(g["generationConfig"]["thinkingConfig"]["thinkingBudget"], -1);
        let goff = compile(WireKind::Gemini, &msgs, &base(ThinkingMode::Off));
        assert_eq!(goff["generationConfig"]["thinkingConfig"]["thinkingBudget"], 0);
    }

    #[test]
    fn malformed_calls_do_not_imply_exec() {
        let args = json!({"code":"text(1)"});
        for (kind, body) in [
            (WireKind::Anthropic, json!({"content":[{"type":"tool_use","input":args}]})),
            (WireKind::OpenAiCompat, json!({"choices":[{"message":{"tool_calls":[{"function":{"arguments":args.to_string()}}]}}]})),
            (WireKind::Gemini, json!({"candidates":[{"content":{"parts":[{"functionCall":{"args":args}}]}}]})),
            (WireKind::OpenAiResponses, json!({"output":[{"type":"function_call","call_id":"a","arguments":args.to_string()}]})),
        ] {
            assert!(parse_response(kind, &body).is_none(), "{kind:?}");
        }
        let extra = json!({"content":[{"type":"tool_use","name":"exec","input":{"code":"text(1)","extra":true}}]});
        let msg = parse_response(WireKind::Anthropic, &extra).unwrap();
        assert_eq!(extract_exec_code(&msg).unwrap_err().code, "invalid_tool_call");
    }

    #[test]
    fn parse_openai_tool_call() {
        let body = json!({"id":"resp-42","choices":[{"message":{"content":"","tool_calls":[{"id":"c1","type":"function","function":{"name":"exec","arguments":"{\"code\":\"text(1)\"}"}}]}}]});
        let m = parse_response(WireKind::OpenAiCompat, &body).unwrap();
        assert_eq!(extract_exec_code(&m).unwrap().unwrap().1, "text(1)");
    }

    #[test]
    fn parse_anthropic_and_gemini_tool_calls() {
        let a = json!({"content":[{"type":"text","text":"hi"},{"type":"tool_use","id":"t1","name":"exec","input":{"code":"text(1)"}}]});
        let m = parse_response(WireKind::Anthropic, &a).unwrap();
        assert_eq!(extract_exec_code(&m).unwrap().unwrap(), ("t1".to_string(), "text(1)".to_string()));
        let g = json!({"candidates":[{"content":{"parts":[{"text":"x"},{"functionCall":{"name":"exec","args":{"code":"text(2)"},"id":"g1"}}]}}]});
        let m2 = parse_response(WireKind::Gemini, &g).unwrap();
        assert_eq!(extract_exec_code(&m2).unwrap().unwrap().1, "text(2)");
    }

    #[test]
    fn native_effort_fields_are_specific_to_the_model() {
        let msgs = vec![Msg::user("hi")];
        let wire = |kind, id: &str, effort| compile(kind, &msgs, &CompileOpts {
            model: id.into(), effort, ..Default::default()
        });
        assert_eq!(wire(WireKind::OpenAiResponses, "gpt-6-sol", Effort::Max)["reasoning"]["effort"], "max");
        assert_eq!(wire(WireKind::Anthropic, "claude-opus-4-6", Effort::XHigh)["output_config"]["effort"], "high");
        assert_eq!(wire(WireKind::Gemini, "gemini-2.5-flash", Effort::Low)["generationConfig"]["thinkingConfig"], json!({"thinkingBudget":512}));
        assert_eq!(wire(WireKind::Gemini, "gemini-4-neon", Effort::XHigh)["generationConfig"]["thinkingConfig"], json!({"thinkingLevel":"XHIGH"}));
    }

    #[test]
    fn signed_gemini_calls_roundtrip_with_and_without_native_ids() {
        for native in [true, false] {
            let mut part = json!({"thoughtSignature":"opaque-signature","functionCall":{"name":"exec","args":{"code":"text(1)"}}});
            if native { part["functionCall"]["id"] = json!("from-provider"); }
            let body = json!({"candidates":[{"content":{"parts":[{"thought":true,"text":"internal"},part]}}]});
            let msg = parse_response(WireKind::Gemini, &body).unwrap();
            let restored = Msg::from_value(&msg.to_value()).unwrap();
            assert_eq!(restored.text_only(), "");
            let (id, code) = extract_exec_code(&restored).unwrap().unwrap();
            assert_eq!(code, "text(1)");
            let history = [Msg::user("hi"), restored, Msg::tool_result(&id,json!("1"),false)];
            let opts = CompileOpts::default();
            let wire = compile(WireKind::Gemini, &history, &opts);
            assert_eq!(wire["contents"][1]["parts"][0], part);
            assert_eq!(wire["contents"][2]["parts"][0]["functionResponse"]["id"], part["functionCall"]["id"]);
            for kind in [WireKind::Anthropic, WireKind::OpenAiCompat, WireKind::OpenAiResponses] {
                assert!(!compile(kind, &history, &opts).to_string().contains("opaque-signature"));
            }
        }
    }

    #[test]
    fn capability_matrix_translates_only_supported_fields() {
        let msgs = vec![Msg::system(SYSTEM_PROMPT), Msg::user("hi")];
        // Strict OpenAI-compatible endpoints must see no reasoning/speed/steering.
        let opts = CompileOpts { model: "grok-4".into(), effort: Effort::Max, thinking_mode: ThinkingMode::Adaptive,
            speed: Speed::Fast, caps: ProviderCapabilities::strict_compat(), ..Default::default() };
        let wire = compile(WireKind::OpenAiCompat, &msgs, &opts);
        for f in ["reasoning", "reasoning_effort", "speed", "previous_response_id", "steering"] {
            assert!(wire.get(f).is_none(), "compat must strip {f}: {wire}");
        }
        let opts2 = CompileOpts { caps: ProviderCapabilities::openai_responses(), ..opts.clone() };
        let w2 = compile(WireKind::OpenAiResponses, &msgs, &opts2);
        assert_eq!(w2["reasoning"]["effort"], "xhigh");
        assert_eq!(w2["service_tier"], "priority");
        assert!(w2.get("messages").is_none());
        // Anthropic never emits speed, response id, or budget_tokens.
        let w3 = compile(WireKind::Anthropic, &msgs, &opts2);
        assert_eq!(w3["thinking"], json!({"type":"adaptive"}));
        assert!(w3.get("budget_tokens").is_none() && w3.get("speed").is_none() && w3.get("previous_response_id").is_none());
    }

    #[test]
    fn disabled_and_between_tools_never_pair_with_max_effort() {
        let msgs = vec![Msg::system(SYSTEM_PROMPT), Msg::user("hi")];
        for mode in [ThinkingMode::Off, ThinkingMode::BetweenTools] {
            let opts = CompileOpts { model: "claude-sonnet-4-7".into(), effort: Effort::Max,
                thinking_mode: mode, caps: ProviderCapabilities::claude_frontier(), ..Default::default() };
            let w = compile(WireKind::Anthropic, &msgs, &opts);
            let txt = w.to_string();
            assert!(!txt.contains("\"max\"") && !txt.contains("\"xhigh\""), "mode {mode:?} + max must clamp: {txt}");
            assert!(w.get("thinking").and_then(|t| t.get("budget_tokens")).is_none());
        }
    }

    #[test]
    fn dynamic_signal_is_last_in_tool_result_not_static_prefix() {
        let sig = "[turn 2 | ctx: 3k/64k | cache: 80% | cost: $0.01 | elapsed: 2.0s/60.0s]";
        let content = json!({"status": sig, "zz_signal": sig, "texts": ["x"],
            "ledger": ["[DONE] write", sig], "error": null, "media": [], "calls": []});
        let call = Msg {
            role: Role::Assistant,
            content: vec![Block::ToolCall { id: "c1".into(), name: "exec".into(), args: json!({"code":"text('x')"}), gemini: None }],
        };
        let msgs = vec![Msg::system(SYSTEM_PROMPT), Msg::user("hi"), call, Msg::tool_result("c1", content, false)];
        let opts = CompileOpts { tool_signatures: vec!["tools.fs.read({path:string}):Promise<unknown>".into()], ..Default::default() };
        for kind in [WireKind::Anthropic, WireKind::OpenAiCompat, WireKind::OpenAiResponses, WireKind::Gemini] {
            let wire = compile(kind, &msgs, &opts).to_string();
            assert_eq!(wire.matches(sig).count(), 1, "{kind:?}");
            assert!(wire.contains("[DONE] write"));
            assert!(!wire.contains("aborted_orphans"));
        }
        let a = compile(WireKind::Anthropic, &msgs, &opts);
        let parts = a["messages"][2]["content"][0]["content"].as_array().unwrap();
        assert_eq!(parts.last().unwrap()["text"], sig, "meter must be last tool-result text block");
        let o = compile(WireKind::OpenAiCompat, &msgs, &opts);
        assert!(o["messages"][3]["content"].as_str().unwrap().ends_with(sig), "wire={o}");
        let prefix = static_prefix(&opts.tool_signatures);
        assert!(!prefix.contains("elapsed:") && !SYSTEM_PROMPT.contains("ctx:"));
    }

    #[test]
    fn anthropic_omits_empty_system_merges_roles_adds_breakpoint_and_roundtrips_thinking() {
        let msgs = vec![
            Msg::system(SYSTEM_PROMPT),
            Msg::user("first"),
            Msg::user("second"),
            Msg {
                role: Role::Assistant,
                content: vec![
                    Block::Thinking { text: "internal".into(), signature: Some("sig123".into()) },
                    Block::Thinking { text: "unsigned".into(), signature: None },
                    Block::RedactedThinking { data: "enc_blob".into() },
                    Block::Text { text: "hello".into() },
                ],
            },
            Msg::user("follow-up"),
        ];
        let opts = CompileOpts {
            model: "claude-sonnet-5-5".into(),
            effort: Effort::High,
            thinking_mode: ThinkingMode::BetweenTools,
            tool_signatures: vec![],
            max_tokens: 1024,
            caps: ProviderCapabilities::claude_frontier(),
            speed: Speed::Standard,
        };
        let wire = compile(WireKind::Anthropic, &msgs, &opts);
        assert_eq!(wire["system"].as_array().unwrap().len(), 1);
        assert_eq!(wire["tool_choice"], json!({"type": "auto", "disable_parallel_tool_use": true}));
        assert_eq!(wire["output_config"]["effort"], "high");
        let messages = wire["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 3);
        assert_eq!(messages[0]["content"].as_array().unwrap().len(), 2);
        let assistant_blocks = messages[1]["content"].as_array().unwrap();
        assert_eq!(assistant_blocks.len(), 3);
        assert_eq!(assistant_blocks[0]["signature"], "sig123");
        assert_eq!(assistant_blocks[1]["type"], "redacted_thinking");
        assert_eq!(messages[2]["content"][0]["cache_control"], json!({"type": "ephemeral"}));

        let parsed = parse_response(WireKind::Anthropic, &json!({
            "stop_reason": "max_tokens",
            "content": [
                {"type": "thinking", "thinking": "plan", "signature": "sigA"},
                {"type": "redacted_thinking", "data": "blobB"},
                {"type": "text", "text": "partial"}
            ]
        })).unwrap();
        assert_eq!(parsed.text_only(), "partial");
        assert!(parsed.content.iter().any(|b| matches!(b, Block::Thinking { signature: Some(s), .. } if s == "sigA")));
    }

    #[test]
    fn responses_and_gemini_and_o3_off_compile_safely() {
        let msgs = vec![Msg::system(SYSTEM_PROMPT), Msg::user("hi")];
        let o3 = compile(WireKind::OpenAiCompat, &msgs, &CompileOpts {
            model: "o3".into(), thinking_mode: ThinkingMode::Off, caps: ProviderCapabilities::openai_chat(), ..Default::default()
        });
        assert!(o3.get("reasoning_effort").is_none());

        let resp_body = json!({
            "status": "incomplete",
            "incomplete_details": {"reason": "max_output_tokens"},
            "output": [
                {"type": "reasoning", "encrypted_content": "enc_r1"},
                {"type": "message", "content": [{"type": "output_text", "text": "ok"}]}
            ]
        });
        assert!(is_truncated(WireKind::OpenAiResponses, &resp_body));
        let parsed = parse_response(WireKind::OpenAiResponses, &resp_body).unwrap();
        let req = compile(WireKind::OpenAiResponses, &[Msg::user("hi"), parsed], &CompileOpts {
            model: "gpt-6".into(), caps: ProviderCapabilities::openai_responses(), ..Default::default()
        });
        assert_eq!(req["include"], json!(["reasoning.encrypted_content"]));
        assert!(req["input"].as_array().unwrap().iter().any(|item| item["encrypted_content"] == "enc_r1"));

        let gemma = compile(WireKind::Gemini, &msgs, &CompileOpts {
            model: "gemma-3-27b-it".into(), caps: ProviderCapabilities::gemini(), ..Default::default()
        });
        assert!(gemma["generationConfig"].get("thinkingConfig").is_none());

        let gem_cap = compile(WireKind::Gemini, &msgs, &CompileOpts {
            model: "gemini-2.5-flash".into(), effort: Effort::High, max_tokens: 1000, caps: ProviderCapabilities::gemini(), ..Default::default()
        });
        assert_eq!(gem_cap["generationConfig"]["thinkingConfig"]["thinkingBudget"], 999);

        let foreign_call = Msg {
            role: Role::Assistant,
            content: vec![Block::ToolCall { id: "toolu_foreign".into(), name: "exec".into(), args: json!({"code":"1"}), gemini: None }],
        };
        let gem_failover = compile(WireKind::Gemini, &[Msg::user("hi"), foreign_call, Msg::tool_result("toolu_foreign", json!("1"), false)], &CompileOpts::default());
        assert!(gem_failover["contents"][1]["parts"][0]["functionCall"].get("id").is_none());
        assert!(gem_failover["contents"][2]["parts"][0]["functionResponse"].get("id").is_none());
    }
}
