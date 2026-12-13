//! MCP integration, both directions:
//! * Client: lazy-loaded external servers over stdio JSON-RPC and Streamable
//!   HTTP (with SSE-framed responses parsed from the POST body stream).
//! * Server: airlock exposes exactly one tool — `exec(code)` — as a local
//!   MCP server for external clients.

use crate::error::{ToolError, TResult};
use crate::ir::SYSTEM_PROMPT_TOOL_DESC;
use crate::sandbox::SandboxOutcome;
use crate::tools::{Broker, McpClientDyn, ToolDef};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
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
        let msg = if text.trim().is_empty() {
            inner.get("content").map(Value::to_string).unwrap_or_else(|| "MCP tool returned an error".to_owned())
        } else {
            text
        };
        return Err(rpc_error_to_tool(&msg));
    }
    if let Some(sc) = inner.get("structuredContent") { return Ok(sc.clone()); }
    if let Some(content) = inner.get("content").and_then(|c| c.as_array()) {
        if content.len() == 1 {
            if let Some(t) = content[0].get("text").and_then(|t| t.as_str()) {
                let trimmed = t.trim_start();
                if trimmed.starts_with('{') || trimmed.starts_with('[') {
                    if let Ok(v) = serde_json::from_str::<Value>(t) { return Ok(v); }
                }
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
    writer: Option<ChildStdin>,
    reader: BufReader<ChildStdout>,
    next_id: u64,
    poisoned: bool,
    #[cfg(windows)]
    _job: Option<crate::process::WindowsJob>,
}

impl Drop for StdioConnection {
    fn drop(&mut self) {
        drop(self.writer.take());
        let deadline = Instant::now() + Duration::from_millis(100);
        while Instant::now() < deadline {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        #[cfg(unix)]
        {
            use rustix::process::{kill_process_group, Pid, Signal};
            let _ = kill_process_group(Pid::from_child(&self.child), Signal::TERM);
            let term_deadline = Instant::now() + Duration::from_millis(150);
            while Instant::now() < term_deadline {
                if matches!(self.child.try_wait(), Ok(Some(_))) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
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
        command.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).envs(env);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            command.process_group(0);
        }
        if let Some(cwd) = cwd { command.current_dir(cwd); }
        let mut child = command.spawn().map_err(|e| ToolError::retry("mcp_spawn", format!("spawn {program}: {e}")))?;
        #[cfg(windows)]
        let job = crate::process::WindowsJob::create(&child).ok();
        let writer = child.stdin.take().expect("piped stdin");
        let reader = BufReader::new(child.stdout.take().expect("piped stdout"));
        let mut connection = StdioConnection {
            child,
            writer: Some(writer),
            reader,
            next_id: 0,
            poisoned: false,
            #[cfg(windows)]
            _job: job,
        };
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
        let Some(writer) = &self.writer else {
            return Err(rpc_error_to_tool("MCP server closed stdin"));
        };
        for fd in [writer.as_fd(), self.reader.get_ref().as_fd()] {
            let flags = fcntl_getfl(fd).map_err(|e| io_error(e.into()))?;
            fcntl_setfl(fd, flags | OFlags::NONBLOCK).map_err(|e| io_error(e.into()))?;
        }
        Ok(())
    }

    fn reset_after_desync(&mut self) {
        self.poisoned = true;
        drop(self.writer.take());
        let _ = self.child.kill();
    }

    fn send(&mut self, message: &Value, deadline: Instant) -> TResult<()> {
        if self.poisoned {
            return Err(rpc_error_to_tool("MCP connection closed after timeout or framing error"));
        }
        let mut bytes = message.to_string().into_bytes();
        bytes.push(b'\n');
        let mut left = bytes.as_slice();
        while !left.is_empty() {
            let Some(writer) = &mut self.writer else {
                return Err(rpc_error_to_tool("MCP server closed stdin"));
            };
            match writer.write(left) {
                Ok(0) => {
                    self.reset_after_desync();
                    return Err(rpc_error_to_tool("MCP server closed stdin"));
                }
                Ok(n) => left = &left[n..],
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if let Err(err) = wait_io(deadline) {
                        self.reset_after_desync();
                        return Err(err);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    self.reset_after_desync();
                    return Err(io_error(e));
                }
            }
        }
        Ok(())
    }

    fn request(&mut self, method: &str, params: Value) -> TResult<Value> {
        if self.poisoned {
            return Err(rpc_error_to_tool("MCP connection closed after timeout or framing error"));
        }
        self.next_id += 1;
        let id = self.next_id;
        let deadline = Instant::now() + TIMEOUT;
        self.send(&request_message(id, method, params), deadline)?;
        let mut line = Vec::new();
        loop {
            let remaining = MAX_MESSAGE.saturating_sub(line.len() as u64);
            if remaining == 0 {
                self.reset_after_desync();
                return Err(rpc_error_to_tool("MCP message exceeds size limit"));
            }
            match self.reader.by_ref().take(remaining).read_until(b'\n', &mut line) {
                Ok(0) => {
                    self.reset_after_desync();
                    return Err(rpc_error_to_tool("MCP server closed stdout"));
                }
                Ok(_) if !line.ends_with(b"\n") => {
                    self.reset_after_desync();
                    return Err(rpc_error_to_tool("unterminated or oversized MCP reply"));
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if let Err(err) = wait_io(deadline) {
                        self.reset_after_desync();
                        return Err(err);
                    }
                    continue;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    self.reset_after_desync();
                    return Err(io_error(e));
                }
            }
            if line.iter().all(|b| b.is_ascii_whitespace()) {
                line.clear();
                continue;
            }
            let message = parse(&line)?;
            line.clear();
            if let Some(method) = message["method"].as_str() {
                if let Some(req_id) = message.get("id").filter(|v| !v.is_null()) {
                    let reply = if method == "ping" { json!({"jsonrpc":"2.0","id":req_id,"result":{}}) }
                        else { json!({"jsonrpc":"2.0","id":req_id,"error":{"code":-32601,"message":"method unsupported"}}) };
                    self.send(&reply, deadline)?;
                }
            } else if message["id"] == id {
                return rpc_result(message);
            }
            if Instant::now() >= deadline {
                self.reset_after_desync();
                return Err(rpc_error_to_tool("MCP request timed out"));
            }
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

impl Drop for HttpClient {
    fn drop(&mut self) {
        let Ok(connection) = self.connection.get_mut() else { return };
        let Some(session_id) = connection.session.take() else { return };
        let Some(Ok(client)) = self.client.get() else { return };
        let Ok((url, _)) = crate::security::service_url(&self.url) else { return };
        let mut req = client.delete(url)
            .timeout(Duration::from_secs(3))
            .header("mcp-session-id", session_id);
        if let Some(version) = &connection.protocol {
            req = req.header("mcp-protocol-version", version);
        }
        if let Some((key, value)) = &self.auth_header {
            req = req.header(key, value);
        }
        let _ = req.send();
    }
}

impl HttpClient {
    pub fn new(namespace: &str, url: &str, auth_header: Option<(String, String)>) -> Self {
        if let Some((_, value)) = &auth_header {
            crate::security::register_secret(value);
            if let Some((_, token)) = value.split_once(' ') {
                let trimmed = token.trim();
                if !trimmed.is_empty() {
                    crate::security::register_secret(trimmed);
                }
            }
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
            .is_some_and(|t| t.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case("text/event-stream"));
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
    let mut data: Vec<u8> = Vec::new();
    let mut event_name: Option<String> = None;
    let mut line = Vec::new();
    loop {
        line.clear();
        let size = reader.read_until(b'\n', &mut line).map_err(io_error)?;
        if size == 0 || matches!(&line[..], b"\n" | b"\r\n") {
            let is_message = event_name.as_deref().is_none_or(|e| e == "message");
            if is_message && !data.iter().all(|b| b.is_ascii_whitespace()) {
                let message = parse(&data)?;
                if message["id"] == *id && message.get("method").is_none() { return Ok(message); }
            }
            data.clear();
            event_name = None;
            if size == 0 { return Err(rpc_error_to_tool("MCP event stream ended before the response")); }
        } else if let Some(field) = line.strip_prefix(b"event:") {
            let trimmed = field.strip_prefix(b" ").unwrap_or(field);
            let name = String::from_utf8_lossy(trimmed).trim_end_matches(['\r', '\n']).to_owned();
            event_name = Some(name);
        } else if let Some(field) = line.strip_prefix(b"data:") {
            let payload = field.strip_prefix(b" ").unwrap_or(field);
            if !data.is_empty() && !data.ends_with(b"\n") {
                data.push(b'\n');
            }
            data.extend_from_slice(payload);
        }
    }
}

impl McpClientDyn for HttpClient {
    fn call_tool(&self, local: &str, args: &Value) -> TResult<Value> {
        let mut connection = self.connection.lock().unwrap();
        self.tools(&mut connection)?;
        let name = connection.tools.as_ref().expect("loaded tools").lookup(local)?.to_owned();
        let result = match self.request(&mut connection, "tools/call", json!({"name":name,"arguments":args})) {
            Ok(res) => res,
            Err(e) if e.code == "mcp_session" => {
                self.tools(&mut connection)?;
                let name = connection.tools.as_ref().expect("loaded tools").lookup(local)?.to_owned();
                self.request(&mut connection, "tools/call", json!({"name":name,"arguments":args}))?
            }
            Err(e) => return Err(e),
        };
        content_to_value(&result)
    }
    fn list_tools(&self) -> TResult<Vec<ToolDef>> {
        let mut connection = self.connection.lock().unwrap();
        self.tools(&mut connection)?;
        Ok(connection.tools.as_ref().expect("loaded tools").definitions.clone())
    }
}

/// Configuration for one `[mcp.<name>]` external MCP server entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerConfig {
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub url: Option<String>,
    pub auth_env: Option<String>,
    pub auth_header: Option<String>,
}

/// Parses `[mcp.<name>]` entries from a TOML config string.
pub fn parse_mcp_servers(text: &str) -> Result<BTreeMap<String, McpServerConfig>, String> {
    let table: toml::Table = toml::from_str(text).map_err(|e| e.to_string())?;
    let Some(mcp_val) = table.get("mcp") else {
        return Ok(BTreeMap::new());
    };
    let mcp_table = mcp_val.as_table().ok_or("[mcp] must be a table")?;
    let mut servers = BTreeMap::new();
    for (name, val) in mcp_table {
        let cfg: McpServerConfig = val
            .clone()
            .try_into()
            .map_err(|e: toml::de::Error| format!("mcp.{name}: {e}"))?;
        if cfg.command.is_none() && cfg.url.is_none() {
            return Err(format!("mcp.{name}: expected `command` or `url`"));
        }
        servers.insert(name.clone(), cfg);
    }
    Ok(servers)
}

/// Loads configured `[mcp.<name>]` servers from user and (when trusted) workspace config.
pub fn load_mcp_servers(root: &Path, trusted: bool) -> Result<BTreeMap<String, McpServerConfig>, String> {
    let mut merged = BTreeMap::new();
    for (path, explicit) in crate::profiles::config_paths(root, trusted) {
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if !explicit && e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        for (name, cfg) in parse_mcp_servers(&text).map_err(|e| format!("{}: {e}", path.display()))? {
            merged.insert(name, cfg);
        }
    }
    Ok(merged)
}

/// Registers configured external MCP servers lazily on `broker`.
pub fn register_configured_servers(broker: &Broker, servers: &BTreeMap<String, McpServerConfig>, root: &Path) {
    for (name, cfg) in servers {
        let ns = sanitize_tool_name(name);
        let cfg = cfg.clone();
        let cwd = root.to_path_buf();
        let name = ns.clone();
        broker.register_mcp_lazy(
            &ns,
            Arc::new(move || -> TResult<Arc<dyn McpClientDyn>> {
                if let Some(cmd) = &cfg.command {
                    let client = McpStdio::spawn(&name, cmd, &cfg.args, Some(&cwd), &cfg.env)?;
                    return Ok(Arc::new(client));
                }
                if let Some(url) = &cfg.url {
                    let auth = cfg.auth_env.as_deref().and_then(|var| {
                        let token = std::env::var(var).ok().filter(|v| !v.trim().is_empty())?;
                        let header_name = cfg.auth_header.clone().unwrap_or_else(|| "Authorization".to_owned());
                        let header_val = if header_name.eq_ignore_ascii_case("authorization")
                            && !token.contains(' ')
                        {
                            format!("Bearer {token}")
                        } else {
                            token
                        };
                        Some((header_name, header_val))
                    });
                    return Ok(Arc::new(HttpClient::new(&name, url, auth)));
                }
                Err(rpc_error_to_tool("MCP server missing command or url"))
            }),
        );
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
    let mut is_initialized = false;
    loop {
        line.clear();
        let n = reader.by_ref().take(MAX_MESSAGE).read_until(b'\n', &mut line)?;
        if n == 0 { break; }
        if line.len() as u64 >= MAX_MESSAGE && !line.ends_with(b"\n") {
            // Drain the remainder of the oversized line cleanly and keep serving.
            let mut byte = [0u8; 1];
            while reader.read(&mut byte)? > 0 && byte[0] != b'\n' {}
            writeln!(stdout, "{}", json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"MCP message exceeds size limit"}}))?;
            stdout.flush()?;
            continue;
        }
        if line.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        let Ok(req) = serde_json::from_slice::<Value>(&line) else {
            writeln!(stdout, "{}", json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}))?;
            stdout.flush()?;
            continue;
        };
        if !req.is_object() {
            writeln!(stdout, "{}", json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Invalid Request"}}))?;
            stdout.flush()?;
            continue;
        }
        let id = req.get("id").cloned();
        let method = req["method"].as_str().unwrap_or("");
        let params = &req["params"];
        if id.is_none() {
            if method == "notifications/initialized" { is_initialized = true; }
            continue;
        }
        let reply: Option<Value> = match method {
            "initialize" => {
                is_initialized = true;
                Some(json!({
                    "jsonrpc":"2.0","id":id,"result":{
                        "protocolVersion": params["protocolVersion"].as_str().filter(|v| PROTOCOLS.contains(v)).unwrap_or(PROTOCOL),
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "airlock", "version": env!("CARGO_PKG_VERSION")}}}))
            }
            "notifications/initialized" | "notifications/cancelled" => None,
            "ping" => Some(json!({"jsonrpc":"2.0","id":id,"result":{}})),
            "tools/list" if !is_initialized => Some(json!({"jsonrpc":"2.0","id":id,"error":{"code":-32002,"message":"server not initialized"}})),
            "tools/list" => Some(json!({
                "jsonrpc":"2.0","id":id,"result":{"tools":[{
                    "name": "exec",
                    "description": SYSTEM_PROMPT_TOOL_DESC,
                    "inputSchema": crate::schema::exec_tool_schema()}]} })),
            "tools/call" if !is_initialized => Some(json!({"jsonrpc":"2.0","id":id,"error":{"code":-32002,"message":"server not initialized"}})),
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
        let stream = b"event: message\ndata: {\"id\":4,\"result\":{}}\n\nevent: ping\ndata: keepalive\n\ndata:\n\ndata: {\"id\":9,\n data: \"result\":42}\n\n";
        let clean = String::from_utf8_lossy(stream).replace("\n data:", "\ndata:");
        let result = read_sse(&mut clean.as_bytes(), &json!(9)).unwrap();
        assert_eq!(result["result"], 42);
    }

    #[test]
    fn content_to_value_preserves_scalar_text_and_handles_empty_errors() {
        let num = content_to_value(&json!({"content":[{"type":"text","text":"42"}]})).unwrap();
        assert_eq!(num, json!({"text": "42"}));
        let obj = content_to_value(&json!({"content":[{"type":"text","text":"{\"k\":1}"}]})).unwrap();
        assert_eq!(obj, json!({"k": 1}));
        let err = content_to_value(&json!({"isError":true,"content":[{"type":"image"}]})).unwrap_err();
        assert!(!err.message.is_empty());
    }

    #[test]
    fn mcp_config_parses_and_gates_untrusted_repo() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(".harness.toml"),
            "[mcp.github]\nurl = \"https://api.githubcopilot.com/mcp/\"\nauth_env = \"GH_TOKEN\"\n[mcp.local]\ncommand = \"node\"\nargs = [\"server.js\"]\n",
        )
        .unwrap();
        let untrusted = load_mcp_servers(dir.path(), false).unwrap();
        assert!(untrusted.is_empty());
        let trusted = load_mcp_servers(dir.path(), true).unwrap();
        assert_eq!(trusted["github"].auth_env.as_deref(), Some("GH_TOKEN"));
        assert_eq!(trusted["local"].command.as_deref(), Some("node"));
    }
}
