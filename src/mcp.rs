//! MCP integration, both directions:
//! * Client: lazy-loaded external servers over stdio JSON-RPC and Streamable
//!   HTTP (with SSE-framed responses parsed from the POST body stream).
//! * Server: airlock exposes exactly one tool — `exec(code)` — as a local
//!   MCP server for external clients.

use crate::error::{ToolError, TResult};
use crate::ir::SYSTEM_PROMPT_TOOL_DESC;
use crate::sandbox::SandboxOutcome;
use crate::tools::{McpClientDyn, ToolDef};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const PROTOCOL: &str = "2025-11-25";
const PROTOCOLS: &[&str] = &[PROTOCOL, "2025-06-18", "2025-03-26", "2024-11-05"];
const MAX_MESSAGE: u64 = 8 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(120);

fn rpc_error_to_tool(msg: &str) -> ToolError {
    ToolError::new("mcp_error", msg)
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

#[derive(Default)]
struct Tools {
    names: HashMap<String, String>,
    definitions: Vec<ToolDef>,
}

impl Tools {
    fn append(&mut self, namespace: &str, result: &Value) -> TResult<()> {
        let tools = result["tools"].as_array().ok_or_else(|| rpc_error_to_tool("tools/list omitted its tools array"))?;
        for tool in tools {
            let name = tool["name"].as_str().filter(|name| !name.is_empty())
                .ok_or_else(|| rpc_error_to_tool("tool is missing its name"))?;
            let local = sanitize_tool_name(name);
            if self.names.insert(local.clone(), name.to_owned()).is_some() {
                return Err(rpc_error_to_tool(&format!("ambiguous tool name in {namespace}: {local}")));
            }
            let input = tool.get("inputSchema").cloned().ok_or_else(|| rpc_error_to_tool("tool is missing inputSchema"))?;
            let mut definition = ToolDef::new(namespace, &local, tool["description"].as_str().unwrap_or(""), input).untrusted();
            let annotations = tool.get("annotations").and_then(Value::as_object);
            let read_only = annotations.and_then(|a| a.get("readOnlyHint")).and_then(Value::as_bool) == Some(true);
            let closed_world = annotations.and_then(|a| a.get("openWorldHint")).and_then(Value::as_bool) == Some(false);
            if !read_only {
                definition = definition.mutating();
            }
            if !closed_world {
                definition = definition.egress();
            }
            definition.output_schema = tool.get("outputSchema").cloned();
            self.definitions.push(definition);
        }
        Ok(())
    }

    fn lookup<'a>(&'a self, local: &str) -> TResult<&'a str> {
        self.names.get(local).map(String::as_str).ok_or_else(|| rpc_error_to_tool(&format!("unknown MCP tool {local:?}")))
    }
}

fn list(namespace: &str, mut request: impl FnMut(Value) -> TResult<Value>) -> TResult<Tools> {
    let mut tools = Tools::default();
    let mut params = json!({});
    let mut seen = std::collections::HashSet::new();
    loop {
        let result = request(params)?;
        tools.append(namespace, &result)?;
        let Some(cursor) = result["nextCursor"].as_str() else { return Ok(tools); };
        if !seen.insert(cursor.to_owned()) || seen.len() >= 100 {
            return Err(rpc_error_to_tool("tools/list pagination did not finish"));
        }
        params = json!({"cursor":cursor});
    }
}

fn init_request() -> Value {
    json!({"protocolVersion": PROTOCOL, "capabilities": {}, "clientInfo": {"name": "airlock", "version": env!("CARGO_PKG_VERSION")}})
}

fn protocol(result: &Value) -> TResult<String> {
    let version = result["protocolVersion"].as_str().filter(|version| PROTOCOLS.contains(version))
        .ok_or_else(|| rpc_error_to_tool("MCP server selected an unsupported protocol version"))?;
    Ok(version.to_owned())
}

fn request_message(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
}

fn initialized() -> Value {
    json!({"jsonrpc":"2.0","method":"notifications/initialized"})
}

fn rpc_result(response: Value) -> TResult<Value> {
    if let Some(e) = response.get("error") { return Err(rpc_error_to_tool(&e.to_string())); }
    response.get("result").cloned().ok_or_else(|| rpc_error_to_tool("MCP reply has no result"))
}

fn parse(message: &[u8]) -> TResult<Value> {
    serde_json::from_slice(message).map_err(|e| rpc_error_to_tool(&format!("invalid JSON-RPC message: {e}")))
}

pub fn sanitize_tool_name(name: &str) -> String {
    let mut s: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '$' { c } else { '_' }).collect();
    if s.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) { s = format!("_{s}"); }
    if s.is_empty() { s = "_tool".into(); }
    s
}

pub struct McpStdio {
    namespace: String,
    connection: Mutex<StdioConnection>,
    tools: Mutex<Option<Tools>>,
}

struct StdioConnection {
    child: Child,
    writer: ChildStdin,
    reader: BufReader<ChildStdout>,
    next_id: u64,
}

impl Drop for StdioConnection {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use rustix::process::{kill_process_group, Pid, Signal};
            match kill_process_group(Pid::from_child(&self.child), Signal::KILL) {
                Ok(()) | Err(rustix::io::Errno::SRCH) => {}
                Err(e) => eprintln!("Could not stop MCP process group: {e}"),
            }
        }
        if let Err(e) = self.child.kill() {
            if e.kind() != io::ErrorKind::InvalidInput { eprintln!("Could not stop MCP server: {e}"); }
        }
        if let Err(e) = self.child.wait() { eprintln!("Could not reap MCP server: {e}"); }
    }
}

impl McpStdio {
    pub fn spawn(namespace: &str, program: &str, args: &[String], cwd: Option<&std::path::Path>, env: &BTreeMap<String, String>) -> TResult<Self> {
        for (name, value) in env {
            if crate::security::sensitive(name) { crate::security::register_secret(value); }
        }
        let mut command = crate::security::child_command(program);
        command.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).envs(env);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            command.process_group(0);
        }
        if let Some(cwd) = cwd { command.current_dir(cwd); }
        let mut child = command.spawn().map_err(|e| ToolError::retry("mcp_spawn", format!("spawn {program}: {e}")))?;
        let writer = child.stdin.take().expect("piped stdin");
        let reader = BufReader::new(child.stdout.take().expect("piped stdout"));
        let mut connection = StdioConnection { child, writer, reader, next_id: 0 };
        #[cfg(unix)]
        connection.nonblocking()?;
        let reply = connection.request("initialize", init_request())?;
        protocol(&reply)?;
        connection.send(&initialized(), Instant::now() + TIMEOUT)?;
        Ok(Self { namespace: namespace.into(), connection: Mutex::new(connection), tools: Mutex::new(None) })
    }

    fn tools(&self, state: &mut Option<Tools>) -> TResult<()> {
        if state.is_none() {
            let mut connection = self.connection.lock().unwrap();
            *state = Some(list(&self.namespace, |params| connection.request("tools/list", params))?);
        }
        Ok(())
    }
}

fn io_error(error: io::Error) -> ToolError {
    ToolError::retry("mcp_io", error.to_string())
}

impl StdioConnection {
    #[cfg(unix)]
    fn nonblocking(&self) -> TResult<()> {
        use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
        use std::os::fd::AsFd as _;
        for fd in [self.writer.as_fd(), self.reader.get_ref().as_fd()] {
            let flags = fcntl_getfl(fd).map_err(|e| io_error(e.into()))?;
            fcntl_setfl(fd, flags | OFlags::NONBLOCK).map_err(|e| io_error(e.into()))?;
        }
        Ok(())
    }

    fn send(&mut self, message: &Value, deadline: Instant) -> TResult<()> {
        let mut bytes = message.to_string().into_bytes();
        bytes.push(b'\n');
        let mut left = bytes.as_slice();
        while !left.is_empty() {
            match self.writer.write(left) {
                Ok(0) => return Err(rpc_error_to_tool("MCP server closed stdin")),
                Ok(n) => left = &left[n..],
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => wait_io(deadline)?,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(io_error(e)),
            }
        }
        Ok(())
    }

    fn request(&mut self, method: &str, params: Value) -> TResult<Value> {
        self.next_id += 1;
        let id = self.next_id;
        let deadline = Instant::now() + TIMEOUT;
        self.send(&request_message(id, method, params), deadline)?;
        let mut line = Vec::new();
        loop {
            let remaining = MAX_MESSAGE.saturating_sub(line.len() as u64);
            if remaining == 0 { return Err(rpc_error_to_tool("MCP message exceeds size limit")); }
            match self.reader.by_ref().take(remaining).read_until(b'\n', &mut line) {
                Ok(0) => return Err(rpc_error_to_tool("MCP server closed stdout")),
                Ok(_) if !line.ends_with(b"\n") => return Err(rpc_error_to_tool("unterminated or oversized MCP reply")),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => { wait_io(deadline)?; continue; }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(io_error(e)),
            }
            let message = parse(&line)?;
            line.clear();
            if let Some(method) = message["method"].as_str() {
                if let Some(id) = message.get("id") {
                    let reply = if method == "ping" { json!({"jsonrpc":"2.0","id":id,"result":{}}) }
                        else { json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"method unsupported"}}) };
                    self.send(&reply, deadline)?;
                }
            } else if message["id"] == id {
                return rpc_result(message);
            }
            if Instant::now() >= deadline { return Err(rpc_error_to_tool("MCP request timed out")); }
        }
    }
}

fn wait_io(deadline: Instant) -> TResult<()> {
    if Instant::now() >= deadline { return Err(rpc_error_to_tool("MCP request timed out")); }
    std::thread::sleep(Duration::from_millis(2));
    Ok(())
}

impl McpClientDyn for McpStdio {
    fn call_tool(&self, local: &str, args: &Value) -> TResult<Value> {
        let mut tools = self.tools.lock().unwrap();
        self.tools(&mut tools)?;
        let name = tools.as_ref().expect("loaded tools").lookup(local)?;
        let response = self.connection.lock().unwrap().request("tools/call", json!({"name":name,"arguments":args}))?;
        content_to_value(&response)
    }
    fn list_tools(&self) -> TResult<Vec<ToolDef>> {
        let mut tools = self.tools.lock().unwrap();
        self.tools(&mut tools)?;
        Ok(tools.as_ref().expect("loaded tools").definitions.clone())
    }
}

pub struct HttpClient {
    namespace: String,
    url: String,
    auth_header: Option<(String, String)>,
    client: OnceLock<TResult<reqwest::blocking::Client>>,
    connection: Mutex<HttpConnection>,
}

#[derive(Default)]
struct HttpConnection {
    protocol: Option<String>,
    session: Option<String>,
    next_id: u64,
    tools: Option<Tools>,
}

impl HttpClient {
    pub fn new(namespace: &str, url: &str, auth_header: Option<(String, String)>) -> Self {
        if let Some((_, value)) = &auth_header {
            crate::security::register_secret(value.strip_prefix("Bearer ").unwrap_or(value));
        }
        Self { namespace: namespace.into(), url: url.into(), auth_header, client: OnceLock::new(),
            connection: Mutex::new(HttpConnection::default()) }
    }

    fn post(&self, body: &Value, connection: &mut HttpConnection) -> TResult<Option<Value>> {
        let error = |e: reqwest::Error| rpc_error_to_tool(&e.without_url().to_string());
        let (url, local) = crate::security::service_url(&self.url)?;
        let client = self.client.get_or_init(|| {
            let builder = reqwest::blocking::Client::builder()
                .redirect(reqwest::redirect::Policy::none()).timeout(TIMEOUT);
            let builder = if local {
                builder.no_proxy().resolve_to_addrs("localhost", &crate::security::LOCALHOST)
            } else { builder.https_only(true) };
            builder.build().map_err(error)
        }).as_ref().map_err(Clone::clone)?;
        let mut request = client.post(url).header("accept", "application/json, text/event-stream");
        if let Some(id) = &connection.session { request = request.header("mcp-session-id", id); }
        if let Some(version) = &connection.protocol { request = request.header("mcp-protocol-version", version); }
        if let Some((key, value)) = &self.auth_header { request = request.header(key, value); }
        let response = request.json(body).send().map_err(error)?;
        if response.status().is_redirection() {
            return Err(rpc_error_to_tool("configure the final MCP URL directly; redirects are disabled"));
        }
        if response.status() == reqwest::StatusCode::NOT_FOUND && connection.session.is_some() {
            *connection = HttpConnection::default();
            return Err(ToolError::retry("mcp_session", "MCP session expired; retry to reconnect"));
        }
        let response = response.error_for_status().map_err(error)?;
        if let Some(id) = response.headers().get("mcp-session-id") {
            connection.session = Some(id.to_str().map_err(|_| rpc_error_to_tool("invalid MCP session ID"))?.to_owned());
        }
        let Some(id) = body.get("id") else { return Ok(None); };
        let streamed = response.headers().get("content-type").and_then(|t| t.to_str().ok())
            .is_some_and(|t| t.starts_with("text/event-stream"));
        let mut body = BufReader::new(response.take(MAX_MESSAGE));
        if streamed { return read_sse(&mut body, id).map(Some); }
        let mut bytes = Vec::new();
        body.read_to_end(&mut bytes).map_err(io_error)?;
        let message = parse(&bytes)?;
        if message["id"] != *id { return Err(rpc_error_to_tool("wrong MCP response ID")); }
        Ok(Some(message))
    }

    fn request(&self, connection: &mut HttpConnection, method: &str, params: Value) -> TResult<Value> {
        connection.next_id += 1;
        let message = request_message(connection.next_id, method, params);
        rpc_result(self.post(&message, connection)?.ok_or_else(|| rpc_error_to_tool("missing MCP response"))?)
    }

    fn tools(&self, connection: &mut HttpConnection) -> TResult<()> {
        if connection.protocol.is_none() {
            let result = self.request(connection, "initialize", init_request())?;
            connection.protocol = Some(protocol(&result)?);
            if let Err(e) = self.post(&initialized(), connection) {
                *connection = HttpConnection::default();
                return Err(e);
            }
        }
        if connection.tools.is_none() {
            connection.tools = Some(list(&self.namespace, |params| self.request(connection, "tools/list", params))?);
        }
        Ok(())
    }
}

fn read_sse(reader: &mut impl BufRead, id: &Value) -> TResult<Value> {
    let mut data = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        let size = reader.read_until(b'\n', &mut line).map_err(io_error)?;
        if size == 0 || matches!(&line[..], b"\n" | b"\r\n") {
            if !data.is_empty() {
                let message = parse(&data)?;
                if message["id"] == *id && message.get("method").is_none() { return Ok(message); }
                data.clear();
            }
            if size == 0 { return Err(rpc_error_to_tool("MCP event stream ended before the response")); }
        } else if let Some(field) = line.strip_prefix(b"data:") {
            data.extend_from_slice(field);
        }
    }
}

impl McpClientDyn for HttpClient {
    fn call_tool(&self, local: &str, args: &Value) -> TResult<Value> {
        let mut connection = self.connection.lock().unwrap();
        self.tools(&mut connection)?;
        let name = connection.tools.as_ref().expect("loaded tools").lookup(local)?.to_owned();
        let result = self.request(&mut connection, "tools/call", json!({"name":name,"arguments":args}))?;
        content_to_value(&result)
    }
    fn list_tools(&self) -> TResult<Vec<ToolDef>> {
        let mut connection = self.connection.lock().unwrap();
        self.tools(&mut connection)?;
        Ok(connection.tools.as_ref().expect("loaded tools").definitions.clone())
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
        if line.starts_with("[DONE]") || line.starts_with("[ABORTED_ORPHAN]") || line.starts_with("[ERROR]") || line.starts_with("[SNAPSHOT]") {
            s.push('\n'); s.push_str(line);
        }
    }
    if s.trim().is_empty() { s = "(no emissions)".into(); }
    s
}

pub fn outcome_to_mcp_content(out: &SandboxOutcome) -> Value {
    let mut content = vec![json!({"type": "text", "text": render_outcome(out)})];
    content.extend(out.media.iter().map(|media| json!({
        "type": media["kind"], "mimeType": media["mime"], "data": media["data_b64"],
    })));
    json!({
        "content": content,
        "structuredContent": {
            "texts": out.texts, "media": out.media, "plan": out.plan,
            "done": out.done, "aborted_orphans": out.aborted_orphans, "error": out.error,
            "ledger": out.ledger,
        },
        "isError": out.error.is_some(),
    })
}

/// Serve the single `exec` tool over stdio until EOF.
pub fn serve_stdio(run: impl Fn(&str) -> TResult<SandboxOutcome>) -> std::io::Result<()> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::BufWriter::new(std::io::stdout());
    let mut reader = BufReader::new(stdin);
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = reader.by_ref().take(MAX_MESSAGE).read_until(b'\n', &mut line)?;
        if n == 0 { break; }
        if !line.ends_with(b"\n") {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "unterminated or oversized MCP message"));
        }
        let Ok(req) = serde_json::from_slice::<Value>(&line) else {
            writeln!(stdout, "{}", json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}))?;
            stdout.flush()?;
            continue;
        };
        let id = req.get("id").cloned();
        let method = req["method"].as_str().unwrap_or("");
        let params = &req["params"];
        if id.is_none() { continue; }
        let reply: Option<Value> = match method {
            "initialize" => Some(json!({
                "jsonrpc":"2.0","id":id,"result":{
                    "protocolVersion": params["protocolVersion"].as_str().filter(|v| PROTOCOLS.contains(v)).unwrap_or(PROTOCOL),
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "airlock", "version": env!("CARGO_PKG_VERSION")}}})),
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
                } else if let Err(error) = crate::schema::validate(&args, &crate::schema::exec_tool_schema()) {
                    Some(json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":error.message}}))
                } else {
                    let result = match run(args["code"].as_str().expect("validated code")) {
                        Ok(out) => outcome_to_mcp_content(&out),
                        Err(e) => json!({"isError":true,"content":[{"type":"text","text":e.to_string()}]}),
                    };
                    Some(json!({"jsonrpc":"2.0","id":id,"result":result}))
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
    fn sse_skips_messages_with_unrelated_ids() {
        let stream = b"event: message\ndata: {\"id\":4,\"result\":{}}\n\ndata: {\"id\":9,\n data: \"result\":42}\n\n";
        let clean = String::from_utf8_lossy(stream).replace("\n data:", "\ndata:");
        let result = read_sse(&mut clean.as_bytes(), &json!(9)).unwrap();
        assert_eq!(result["result"], 42);
    }
}
