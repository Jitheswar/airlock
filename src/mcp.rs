//! MCP integration, both directions:
//! * Client: lazy-loaded external servers over stdio JSON-RPC and Streamable
//!   HTTP (with SSE-framed responses parsed from the POST body stream).
//! * Server: airlockd exposes exactly one tool — `exec(code)` — as a local
//!   MCP server. This is the Subscription CLI Bridge core: claude/codex/
//!   opencode are spawned with their built-in tools disabled and pointed at
//!   this server, so the subscription model runs entirely through our sandbox.

use crate::error::{ToolError, TResult};
use crate::ir::SYSTEM_PROMPT_TOOL_DESC;
use crate::kv::DiskKv;
use crate::sandbox::{Sandbox, SandboxLimits, SandboxOutcome};
use crate::tools::{Broker, McpClientDyn, ToolDef};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Mutex;

const PROTOCOL: &str = "2024-11-05";

fn rpc_error_to_tool(msg: &str) -> ToolError {
    ToolError::new("mcp_error", msg.to_string()).with_detail("retryable", json!(false))
}

fn content_to_value(result: &Value) -> TResult<Value> {
    if let Some(err) = result.get("error") {
        return Err(rpc_error_to_tool(&err.to_string()));
    }
    let inner = result.get("result").unwrap_or(result);
    if inner.get("isError").and_then(|v| v.as_bool()) == Some(true) {
        let text = inner.get("content").and_then(|c| c.as_array())
            .map(|a| a.iter().filter_map(|b| b.get("text").and_then(|t| t.as_str())).collect::<Vec<_>>().join("\n"))
            .unwrap_or_default();
        return Err(rpc_error_to_tool(&text));
    }
    if let Some(sc) = inner.get("structuredContent") { return Ok(sc.clone()); }
    if let Some(content) = inner.get("content").and_then(|c| c.as_array()) {
        if content.len() == 1 {
            if let Some(t) = content[0].get("text").and_then(|t| t.as_str()) {
                if let Ok(v) = serde_json::from_str::<Value>(t) { return Ok(v); }
                return Ok(json!({"text": t}));
            }
        }
        return Ok(json!({"content": content}));
    }
    Ok(inner.clone())
}

fn defs_from_list(ns: &str, result: &Value) -> Vec<ToolDef> {
    let mut out = Vec::new();
    if let Some(tools) = result.get("tools").and_then(|t| t.as_array()) {
        for t in tools {
            let name = t.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string();
            if name.is_empty() { continue; }
            let desc = t.get("description").and_then(|d| d.as_str()).unwrap_or("").to_string();
            let schema = t.get("inputSchema").cloned()
                .unwrap_or_else(|| json!({"type":"object","properties":{}}));
            let mut def = ToolDef::new(ns, &sanitize_tool_name(&name), &desc, schema);
            // External MCP servers are untrusted sources by default: their
            // outputs taint the session (CaMeL), escalating later mutations to HITL.
            def.untrusted_source = true;
            if let Some(o) = t.get("outputSchema") { def.output_schema = Some(o.clone()); }
            out.push(def);
        }
    }
    out
}

pub fn sanitize_tool_name(name: &str) -> String {
    let mut s: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '$' { c } else { '_' }).collect();
    if s.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) { s = format!("_{s}"); }
    if s.is_empty() { s = "_tool".into(); }
    s
}

// ---------------- stdio client ----------------
pub struct McpStdio {
    ns: String,
    _child: Mutex<Child>,
    stdin: Mutex<ChildStdin>,
    reader: Mutex<BufReader<std::process::ChildStdout>>,
    next_id: Mutex<i64>,
}

impl McpStdio {
    pub fn spawn(ns: &str, program: &str, args: &[String], cwd: Option<&std::path::Path>, env: &BTreeMap<String, String>) -> TResult<Self> {
        let mut cmd = Command::new(program);
        cmd.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit());
        if let Some(c) = cwd { cmd.current_dir(c); }
        for (k, v) in env { cmd.env(k, v); }
        let mut child = cmd.spawn().map_err(|e| ToolError::retry("mcp_spawn", format!("spawn {program}: {e}")))?;
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let c = Self { ns: ns.into(), _child: Mutex::new(child), stdin: Mutex::new(stdin),
            reader: Mutex::new(BufReader::new(stdout)), next_id: Mutex::new(0) };
        c.request("initialize", json!({"protocolVersion": PROTOCOL, "capabilities": {}, "clientInfo": {"name": "airlock", "version": env!("CARGO_PKG_VERSION")}}))?;
        c.notify("notifications/initialized", json!({}));
        Ok(c)
    }
    fn next(&self) -> i64 { let mut n = self.next_id.lock().unwrap(); *n += 1; *n }
    fn send(&self, v: &Value) -> TResult<()> {
        let line = serde_json::to_string(v).map_err(|e| ToolError::new("mcp", e.to_string()))?;
        let mut w = self.stdin.lock().unwrap();
        writeln!(w, "{line}").map_err(|e| ToolError::retry("mcp_io", e.to_string()))?;
        w.flush().map_err(|e| ToolError::retry("mcp_io", e.to_string()))?;
        Ok(())
    }
    fn notify(&self, method: &str, params: Value) {
        let _ = self.send(&json!({"jsonrpc":"2.0","method":method,"params":params}));
    }
    fn request(&self, method: &str, params: Value) -> TResult<Value> {
        let id = self.next();
        self.send(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))?;
        let mut reader = self.reader.lock().unwrap();
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).map_err(|e| ToolError::retry("mcp_io", e.to_string()))?;
            if n == 0 { return Err(ToolError::retry("mcp_eof", "MCP server closed stdout")); }
            let Ok(v) = serde_json::from_str::<Value>(line.trim()) else { continue };
            if v.get("id").and_then(|x| x.as_i64()) == Some(id) {
                if let Some(e) = v.get("error") { return Err(rpc_error_to_tool(&e.to_string())); }
                return Ok(v.get("result").cloned().unwrap_or(Value::Null));
            }
            // notifications / server-initiated requests: answer pings, ignore the rest
            if v.get("method").and_then(|m| m.as_str()) == Some("ping") {
                drop(reader);
                let _ = self.send(&json!({"jsonrpc":"2.0","id":v.get("id").cloned().unwrap_or(Value::Null),"result":{}}));
                reader = self.reader.lock().unwrap();
            }
        }
    }
}

impl McpClientDyn for McpStdio {
    fn call_tool(&self, name: &str, args: &Value) -> TResult<Value> {
        let r = self.request("tools/call", json!({"name": name, "arguments": args}))?;
        content_to_value(&json!({"result": r}))
    }
    fn list_tools(&self) -> TResult<Vec<ToolDef>> {
        let r = self.request("tools/list", json!({}))?;
        Ok(defs_from_list(&self.ns, &r))
    }
}

// ---------------- Streamable HTTP client ----------------
pub struct HttpClient {
    ns: String,
    base: String,
    auth_header: Option<(String, String)>,
    session_id: Mutex<Option<String>>,
}

impl HttpClient {
    pub fn new(ns: &str, base: &str, auth_header: Option<(String, String)>) -> Self {
        Self { ns: ns.into(), base: base.trim_end_matches('/').into(), auth_header, session_id: Mutex::new(None) }
    }
    fn client(&self) -> reqwest::blocking::Client {
        reqwest::blocking::Client::builder().timeout(std::time::Duration::from_secs(120)).build()
            .unwrap_or_else(|_| reqwest::blocking::Client::new())
    }
    fn post(&self, body: &Value) -> TResult<Value> {
        let mut req = self.client().post(&self.base)
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream");
        if let Some(h) = self.session_id.lock().unwrap().clone() { req = req.header("mcp-session-id", h); }
        if let Some((k, v)) = &self.auth_header { req = req.header(k.clone(), v.clone()); }
        let resp = req.json(body).send().map_err(|e| ToolError::retry("mcp_http", e.to_string()))?;
        if let Some(sid) = resp.headers().get("mcp-session-id").and_then(|h| h.to_str().ok()) {
            *self.session_id.lock().unwrap() = Some(sid.to_string());
        }
        let status = resp.status();
        let text = resp.text().map_err(|e| ToolError::retry("mcp_http", e.to_string()))?;
        if !status.is_success() {
            return Err(ToolError::new("mcp_http", format!("HTTP {status}: {}", crate::tools::truncate(&text, 400))));
        }
        // JSON or SSE-framed JSON-RPC
        if let Ok(v) = serde_json::from_str::<Value>(&text) { return Ok(v); }
        let msgs = parse_sse_messages(&text);
        let want_id = body.get("id").cloned();
        for m in &msgs {
            if want_id.is_none() || m.get("id") == want_id.as_ref() { return Ok(m.clone()); }
        }
        msgs.into_iter().next().ok_or_else(|| ToolError::new("mcp_http", "empty MCP response"))
    }
    fn request(&self, id: i64, method: &str, params: Value) -> TResult<Value> {
        let v = self.post(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))?;
        if let Some(e) = v.get("error") { return Err(rpc_error_to_tool(&e.to_string())); }
        Ok(v.get("result").cloned().unwrap_or(v))
    }
    pub fn initialize(&self) -> TResult<()> {
        let _ = self.request(1, "initialize", json!({"protocolVersion": PROTOCOL, "capabilities": {}, "clientInfo": {"name": "airlock", "version": env!("CARGO_PKG_VERSION")}}))?;
        let _ = self.post(&json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}}));
        Ok(())
    }
}

pub fn parse_sse_messages(text: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(d) = line.strip_prefix("data:") {
            let d = d.trim();
            if d.is_empty() || d == "[DONE]" { continue; }
            if let Ok(v) = serde_json::from_str::<Value>(d) { out.push(v); }
        }
    }
    out
}

impl McpClientDyn for HttpClient {
    fn call_tool(&self, name: &str, args: &Value) -> TResult<Value> {
        if self.session_id.lock().unwrap().is_none() { self.initialize()?; }
        let r = self.request(2, "tools/call", json!({"name": name, "arguments": args}))?;
        content_to_value(&json!({"result": r}))
    }
    fn list_tools(&self) -> TResult<Vec<ToolDef>> {
        if self.session_id.lock().unwrap().is_none() { self.initialize()?; }
        let r = self.request(3, "tools/list", json!({}))?;
        Ok(defs_from_list(&self.ns, &r))
    }
}

// ---------------- one-tool MCP server (the bridge) ----------------
pub fn render_outcome(out: &SandboxOutcome) -> String {
    let mut s = String::new();
    for t in &out.texts { if !s.is_empty() { s.push('\n'); } s.push_str(t); }
    for m in &out.media {
        s.push_str(&format!("\n[media {} {}]", m.get("kind").and_then(|v| v.as_str()).unwrap_or("?"),
            m.get("mime").and_then(|v| v.as_str()).unwrap_or("?")));
    }
    for line in &out.ledger {
        if line.starts_with("[DONE]") || line.starts_with("[ABORTED_ORPHAN]") || line.starts_with("[ERROR]") {
            s.push('\n'); s.push_str(line);
        }
    }
    if s.trim().is_empty() { s = "(no emissions)".into(); }
    s
}

pub fn outcome_to_mcp_content(out: &SandboxOutcome) -> Value {
    json!({
        "content": [{"type": "text", "text": render_outcome(out)}],
        "structuredContent": {
            "texts": out.texts, "media": out.media, "plan": out.plan,
            "done": out.done, "aborted_orphans": out.aborted_orphans, "error": out.error,
            "ledger": out.ledger,
        },
        "isError": out.error.is_some(),
    })
}

/// Serve the single `exec` tool over stdio until EOF. `make` builds a fresh
/// (broker, kv, limits) per call so HITL/taint state is per-request clean
/// unless the factory chooses to share.
pub fn serve_stdio<F>(make: F) -> std::io::Result<()>
where F: Fn() -> (Broker, DiskKv, SandboxLimits) {
    let stdin = std::io::stdin();
    let mut stdout = std::io::BufWriter::new(std::io::stdout());
    let mut reader = BufReader::new(stdin);
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 { break; }
        let Ok(req) = serde_json::from_str::<Value>(line.trim()) else { continue };
        let id = req.get("id").cloned();
        let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(json!({}));
        let reply: Option<Value> = match method {
            "initialize" => Some(json!({
                "jsonrpc":"2.0","id":id,"result":{
                    "protocolVersion": PROTOCOL,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "airlockd", "version": env!("CARGO_PKG_VERSION")}}})),
            "notifications/initialized" | "notifications/cancelled" => None,
            "ping" => Some(json!({"jsonrpc":"2.0","id":id,"result":{}})),
            "tools/list" => Some(json!({
                "jsonrpc":"2.0","id":id,"result":{"tools":[{
                    "name": "exec",
                    "description": SYSTEM_PROMPT_TOOL_DESC,
                    "inputSchema": crate::schema::exec_tool_schema()}]} })),
            "tools/call" => {
                let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or(json!({}));
                if name != "exec" {
                    Some(json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":format!("unknown tool {name:?}; only exec is exposed")}}))
                } else {
                    let code = args.get("code").and_then(|c| c.as_str()).unwrap_or("");
                    let (broker, kv, limits) = make();
                    let sb = Sandbox::new(broker, kv, limits);
                    let out = sb.run(code);
                    Some(json!({"jsonrpc":"2.0","id":id,"result": outcome_to_mcp_content(&out)}))
                }
            }
            _ => Some(json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":format!("method not found: {method}")}})),
        };
        if let Some(r) = reply {
            writeln!(stdout, "{r}")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sanitize_names() {
        assert_eq!(sanitize_tool_name("get-user"), "get_user");
        assert_eq!(sanitize_tool_name("9lives"), "_9lives");
    }
    #[test]
    fn sse_parse() {
        let text = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\ndata: [DONE]\n";
        let ms = parse_sse_messages(text);
        assert_eq!(ms.len(), 1);
    }
    #[test]
    fn defs_mark_untrusted() {
        let list = json!({"tools":[{"name":"fetch","description":"f","inputSchema":{"type":"object"}}]});
        let d = defs_from_list("web", &list);
        assert!(d[0].untrusted_source);
        assert_eq!(d[0].full(), "web.fetch");
    }
}
