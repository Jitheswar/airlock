//! Host control plane: tool registry, broker, built-in local tools, CaMeL-style
//! provenance taint + HITL escalation, schema validation on both directions.
//!
//! Guest JS has zero authority: every capability crosses this broker, which
//! validates args against the tool's JSON Schema, checks taint policy, and
//! only then dispatches to a handler (builtin process/filesystem or an
//! MCP client). Credentials never pass through here to the guest.

use crate::error::{err_blocked, err_denied, ToolError, TResult};
use crate::ir::deterministic_json;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct ToolDef {
    pub ns: String,
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    pub output_schema: Option<Value>,
    pub mutating: bool,
    pub egress: bool,
    pub untrusted_source: bool,
}

impl ToolDef {
    pub fn full(&self) -> String { format!("{}.{}", self.ns, self.name) }
    pub fn new(ns: &str, name: &str, desc: &str, input: Value) -> Self {
        Self { ns: ns.into(), name: name.into(), description: desc.into(), input_schema: input,
               output_schema: None, mutating: false, egress: false, untrusted_source: false }
    }
    pub fn mutating(mut self) -> Self { self.mutating = true; self }
    pub fn egress(mut self) -> Self { self.egress = true; self }
    pub fn untrusted(mut self) -> Self { self.untrusted_source = true; self }
}

#[derive(Debug, Clone)]
pub struct HitlRequest {
    pub tool: String,
    pub args_summary: String,
    pub reason: String,
    pub tainted: bool,
}

pub type Approver = Arc<dyn Fn(&HitlRequest) -> bool + Send + Sync>;
pub type AgentRunner = Arc<dyn Fn(&str, &Value) -> TResult<Value> + Send + Sync>;
pub type McpLoader = Arc<dyn Fn() -> TResult<Arc<dyn McpClientDyn>> + Send + Sync>;

pub trait McpClientDyn: Send + Sync {
    fn call_tool(&self, name: &str, args: &Value) -> TResult<Value>;
    fn list_tools(&self) -> TResult<Vec<ToolDef>>;
}

#[derive(Default)]
struct Taint { tainted: bool, sources: Vec<String> }

struct Inner {
    root: PathBuf,
    tools: Mutex<BTreeMap<String, ToolDef>>,
    approver: Approver,
    taint: Mutex<Taint>,
    mcp: Mutex<HashMap<String, Arc<dyn McpClientDyn>>>,
    loaders: Mutex<HashMap<String, McpLoader>>,
    agent_runner: Mutex<Option<AgentRunner>>,
}

#[derive(Clone)]
pub struct Broker { inner: Arc<Inner> }

impl Broker {
    pub fn new(root: PathBuf, approver: Approver) -> Self {
        let b = Self { inner: Arc::new(Inner {
            root, tools: Mutex::new(BTreeMap::new()), approver,
            taint: Mutex::new(Taint::default()), mcp: Mutex::new(HashMap::new()),
            loaders: Mutex::new(HashMap::new()), agent_runner: Mutex::new(None),
        })};
        for t in builtin_tools() { b.register(t); }
        b
    }
    pub fn root(&self) -> &Path { &self.inner.root }
    pub fn approver(&self) -> Approver { self.inner.approver.clone() }
    pub fn with_approver(&self, approver: Approver) -> Self {
        let taint = {
            let t = self.inner.taint.lock().unwrap();
            Taint { tainted: t.tainted, sources: t.sources.clone() }
        };
        Self { inner: Arc::new(Inner {
            root: self.inner.root.clone(),
            tools: Mutex::new(self.inner.tools.lock().unwrap().clone()),
            approver,
            taint: Mutex::new(taint),
            mcp: Mutex::new(self.inner.mcp.lock().unwrap().clone()),
            loaders: Mutex::new(self.inner.loaders.lock().unwrap().clone()),
            agent_runner: Mutex::new(self.inner.agent_runner.lock().unwrap().clone()),
        }) }
    }
    pub fn register(&self, def: ToolDef) {
        self.inner.tools.lock().unwrap().insert(def.full(), def);
    }
    pub fn set_agent_runner(&self, r: AgentRunner) {
        *self.inner.agent_runner.lock().unwrap() = Some(r);
    }
    pub fn all_tools(&self) -> Vec<ToolDef> {
        self.inner.tools.lock().unwrap().values().cloned().collect()
    }
    pub fn signatures(&self) -> Vec<String> {
        self.all_tools().iter().map(|t| crate::schema::micro_signature(&t.ns, &t.name, &t.input_schema, t.output_schema.as_ref())).collect()
    }
    pub fn search(&self, query: &str) -> Vec<String> {
        let q = query.to_lowercase();
        let mut out = Vec::new();
        for t in self.all_tools() {
            let hay = format!("{} {} {}", t.full(), t.description, deterministic_json(&t.input_schema)).to_lowercase();
            if q.is_empty() || q.split_whitespace().all(|w| hay.contains(w)) { out.push(t.full()); }
        }
        // lazy MCP namespaces count as searchable even before first load
        for ns in self.inner.loaders.lock().unwrap().keys() {
            let f = format!("{ns}.*");
            if !out.iter().any(|x| x.starts_with(&format!("{ns}."))) { out.push(f); }
        }
        out.sort(); out.dedup();
        out
    }
    pub fn describe(&self, full: &str) -> TResult<String> {
        if let Some(t) = self.inner.tools.lock().unwrap().get(full) {
            return Ok(format!("{} — {}\ninput: {}\noutput: {}",
                t.full(), t.description, deterministic_json(&t.input_schema),
                t.output_schema.as_ref().map(deterministic_json).unwrap_or_else(|| "unknown".into())));
        }
        // maybe a lazy MCP namespace member
        if let Some((ns, name)) = full.split_once('.') {
            self.ensure_mcp(ns)?;
            if let Some(t) = self.inner.tools.lock().unwrap().get(full) {
                return Ok(format!("{} — {}\ninput: {}", t.full(), t.description, deterministic_json(&t.input_schema)));
            }
            let _ = name;
        }
        Err(ToolError::new("not_found", format!("no such tool {full:?}")))
    }
    pub fn is_tainted(&self) -> bool { self.inner.taint.lock().unwrap().tainted }
    pub fn taint_sources(&self) -> Vec<String> { self.inner.taint.lock().unwrap().sources.clone() }
    pub fn force_taint(&self, source: &str) {
        let mut t = self.inner.taint.lock().unwrap();
        t.tainted = true;
        if !t.sources.iter().any(|s| s == source) { t.sources.push(source.into()); }
    }

    pub fn register_mcp(&self, ns: &str, client: Arc<dyn McpClientDyn>) -> TResult<()> {
        let defs = client.list_tools()?;
        self.inner.mcp.lock().unwrap().insert(ns.into(), client);
        for d in defs { self.register(d); }
        Ok(())
    }
    pub fn register_mcp_lazy(&self, ns: &str, loader: Arc<dyn Fn() -> TResult<Arc<dyn McpClientDyn>> + Send + Sync>) {
        self.inner.loaders.lock().unwrap().insert(ns.into(), loader);
    }
    fn ensure_mcp(&self, ns: &str) -> TResult<()> {
        if self.inner.mcp.lock().unwrap().contains_key(ns) { return Ok(()); }
        let loader = self.inner.loaders.lock().unwrap().get(ns).cloned();
        match loader {
            Some(l) => { let client = l()?; self.register_mcp(ns, client) }
            None => Err(ToolError::new("not_found", format!("no such tool namespace {ns:?}"))),
        }
    }

    /// Brokered call: validate -> taint/HITL gate -> dispatch -> validate response.
    pub fn call(&self, ns: &str, name: &str, args: &Value) -> TResult<Value> {
        let full = format!("{ns}.{name}");
        if !self.inner.tools.lock().unwrap().contains_key(&full) {
            // lazy MCP?
            if self.inner.loaders.lock().unwrap().contains_key(ns) {
                self.ensure_mcp(ns)?;
            } else {
                return Err(ToolError::new("not_found", format!("unknown tool {full}"))
                    .with_detail("available", json!(self.search(ns))));
            }
        }
        let def = self.inner.tools.lock().unwrap().get(&full).cloned()
            .ok_or_else(|| ToolError::new("not_found", format!("unknown tool {full}")))?;
        crate::schema::validate(args, &def.input_schema)?;
        let needs_hitl = (def.mutating || def.egress) && self.is_tainted();
        if needs_hitl {
            let req = HitlRequest {
                tool: full.clone(),
                args_summary: truncate(&deterministic_json(args), 500),
                reason: format!("tainted by untrusted source(s) {}: mutating/egress call escalated to HITL",
                    self.taint_sources().join(", ")),
                tainted: true,
            };
            if !(self.inner.approver)(&req) {
                return Err(err_denied(format!("HITL denied {full} (tainted)")));
            }
        }
        let out = self.dispatch(&def, args)?;
        if let Some(out_schema) = &def.output_schema {
            crate::schema::validate(&out, out_schema)
                .map_err(|e| ToolError::new("response_validation", format!("{full} response invalid: {}", e.message)).with_detail("details", e.to_value()))?;
        }
        if def.untrusted_source { self.force_taint(&full); }
        Ok(out)
    }

    fn dispatch(&self, def: &ToolDef, args: &Value) -> TResult<Value> {
        match def.full().as_str() {
            "fs.read" => self.fs_read(args),
            "fs.edit" => self.fs_edit(args),
            "fs.write" => self.fs_write(args),
            "fs.glob" => self.fs_glob(args),
            "fs.grep" => self.fs_grep(args),
            "sh.run" => self.sh_run(args),
            "git.status" => self.git_status(args),
            "git.diff" => self.git_diff(args),
            "agent.run" => self.agent_run(args),
            _ => {
                if self.inner.mcp.lock().unwrap().contains_key(&def.ns) {
                    let client = self.inner.mcp.lock().unwrap().get(&def.ns).unwrap().clone();
                    return client.call_tool(&def.name, args);
                }
                if self.inner.loaders.lock().unwrap().contains_key(&def.ns) {
                    self.ensure_mcp(&def.ns)?;
                    let client = self.inner.mcp.lock().unwrap().get(&def.ns).cloned()
                        .ok_or_else(|| ToolError::new("not_found", "mcp namespace vanished"))?;
                    return client.call_tool(&def.name, args);
                }
                Err(ToolError::new("not_found", format!("no handler for {}", def.full())))
            }
        }
    }

    fn agent_run(&self, args: &Value) -> TResult<Value> {
        let prompt = args.get("prompt").and_then(|v| v.as_str())
            .ok_or_else(|| ToolError::new("validation", "agent.run: prompt required"))?;
        let schema = args.get("schema").cloned().unwrap_or(json!({"type":"object"}));
        let runner = self.inner.agent_runner.lock().unwrap().clone()
            .ok_or_else(|| ToolError::new("agent_unavailable", "no subagent runner configured"))?;
        runner(prompt, &schema)
    }

    // ---------- path confinement + secret blocking ----------
    fn resolve(&self, path: &str) -> TResult<(PathBuf, PathBuf)> {
        let root_canon = fs_canonical(&self.inner.root);
        let joined = if Path::new(path).is_absolute() { PathBuf::from(path) } else { self.inner.root.join(path) };
        let norm = lexical_normalize(&joined);
        if is_blocked_rel(&norm, &root_canon) {
            return Err(err_blocked(format!("path {path:?} is blocked (secret/vault material is never exposed to tools)")));
        }
        if !norm.starts_with(&root_canon) {
            return Err(err_blocked(format!("path {path:?} escapes workspace root")));
        }
        Ok((root_canon, norm))
    }

    fn fs_read(&self, args: &Value) -> TResult<Value> {
        let path = req_str(args, "path")?;
        let (_, abs) = self.resolve(&path)?;
        let bytes = std::fs::read(&abs).map_err(|e| ToolError::new("io", format!("read {path}: {e}")))?;
        match String::from_utf8(bytes.clone()) {
            Ok(content) => {
                let max = args.get("max_bytes").and_then(|v| v.as_u64()).unwrap_or(512 * 1024) as usize;
                let (content, truncated) = if content.len() > max {
                    (content[..max].to_string(), true)
                } else { (content, false) };
                Ok(json!({"path": path, "content": content, "bytes": bytes.len(), "truncated": truncated}))
            }
            Err(_) => Err(ToolError::new("binary", format!("{path} is not UTF-8 text"))),
        }
    }
    fn fs_write(&self, args: &Value) -> TResult<Value> {
        let path = req_str(args, "path")?;
        let content = req_str(args, "content")?;
        let (_, abs) = self.resolve(&path)?;
        if let Some(parent) = abs.parent() { std::fs::create_dir_all(parent).map_err(io_err)?; }
        std::fs::write(&abs, content.as_bytes()).map_err(io_err)?;
        Ok(json!({"path": path, "bytes": content.len()}))
    }
    fn fs_edit(&self, args: &Value) -> TResult<Value> {
        let path = req_str(args, "path")?;
        let search = req_str(args, "search")?;
        let replace = req_str(args, "replace")?;
        if search.is_empty() { return Err(ToolError::new("validation", "fs.edit: search must be non-empty")); }
        let (_, abs) = self.resolve(&path)?;
        let content = std::fs::read_to_string(&abs).map_err(|e| ToolError::new("io", format!("read {path}: {e}")))?;
        let occ: Vec<usize> = content.match_indices(&search).map(|(i, _)| i).collect();
        if occ.len() != 1 {
            let mut details = BTreeMap::new();
            details.insert("occurrences".into(), json!(occ.len()));
            if occ.len() > 1 {
                let lines: Vec<Value> = occ.iter().map(|&pos| {
                    let line_no = content[..pos].matches('\n').count() + 1;
                    let line = content.lines().nth(line_no - 1).unwrap_or("");
                    json!({"line": line_no, "preview": truncate(line, 160)})
                }).collect();
                details.insert("occurrences_lines".into(), Value::Array(lines));
            } else {
                details.insert("nearest_lines".into(), nearest_lines(&content, &search));
            }
            return Err(ToolError::new("edit_no_unique_match",
                format!("fs.edit: search occurs {} time(s) in {path}; needs exactly 1", occ.len()))
                .with_detail("details", Value::Object(details.into_iter().collect())));
        }
        let new_content = format!("{}{}{}", &content[..occ[0]], replace, &content[occ[0] + search.len()..]);
        std::fs::write(&abs, new_content.as_bytes()).map_err(io_err)?;
        Ok(json!({"path": path, "replaced_bytes": search.len(), "new_bytes": new_content.len()}))
    }
    fn fs_glob(&self, args: &Value) -> TResult<Value> {
        let pattern = req_str(args, "pattern")?;
        let root = self.inner.root.clone();
        let mut out = Vec::new();
        walk_files(&root, &root, &mut |rel| {
            if glob_match(&pattern, &rel) { out.push(rel); }
        });
        out.sort();
        out.truncate(1000);
        Ok(json!({"pattern": pattern, "matches": out}))
    }
    fn fs_grep(&self, args: &Value) -> TResult<Value> {
        let pattern = req_str(args, "pattern")?;
        let re = regex::Regex::new(&pattern).map_err(|e| ToolError::new("validation", format!("bad regex: {e}")))?;
        let path_arg = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
        let base_rel = path_arg.to_string();
        let (_, base_abs) = self.resolve(&base_rel)?;
        let root = self.inner.root.clone();
        let mut matches = Vec::new();
        let mut files = Vec::new();
        if base_abs.is_file() { files.push(base_abs.clone()); }
        else { walk_files(&root, &base_abs, &mut |rel| files.push(root.join(rel))); }
        files.sort();
        'outer: for f in &files {
            let Ok(content) = std::fs::read_to_string(f) else { continue };
            if content.contains('\0') { continue; }
            for (i, line) in content.lines().enumerate() {
                if re.is_match(line) {
                    let rel = f.strip_prefix(&root).unwrap_or(f).to_string_lossy().into_owned();
                    matches.push(json!({"path": rel, "line": i + 1, "text": truncate(line, 300)}));
                    if matches.len() >= 200 { break 'outer; }
                }
            }
        }
        Ok(json!({"pattern": pattern, "matches": matches}))
    }

    fn sh_run(&self, args: &Value) -> TResult<Value> {
        let cmd_str = req_str(args, "cmd")?;
        let want_net = args.get("network").and_then(|v| v.as_bool()).unwrap_or(false);
        let timeout_ms = args.get("timeout_ms").and_then(|v| v.as_u64()).unwrap_or(30_000).min(300_000);
        let start = Instant::now();
        let jail = if want_net { Jailed::No } else { Jailed::Net };
        let output = run_shell(&self.inner.root, &cmd_str, timeout_ms, jail);
        match output {
            Ok((status, stdout, stderr, jailed)) => Ok(json!({
                "cmd": cmd_str, "exit_code": status, "stdout": stdout, "stderr": stderr,
                "duration_ms": start.elapsed().as_millis(), "network_jailed": jailed})),
            Err(e) => Err(ToolError::retry("io", format!("sh.run failed to spawn: {e}"))),
        }
    }

    fn git_status(&self, _args: &Value) -> TResult<Value> {
        let out = run_git(&self.inner.root, &["status", "--porcelain=v1", "-b"])?;
        let mut branch = String::new();
        let mut files = Vec::new();
        for line in out.lines() {
            if let Some(b) = line.strip_prefix("## ") { branch = b.trim().trim_start_matches("No commits yet on ").to_string(); }
            else if line.len() > 3 { files.push(json!({"status": &line[..2], "path": line[3..].trim()})); }
        }
        Ok(json!({"branch": branch, "files": files, "clean": files.is_empty()}))
    }
    fn git_diff(&self, args: &Value) -> TResult<Value> {
        let mut a = vec!["diff", "--no-color"];
        let path = args.get("path").and_then(|v| v.as_str());
        let out = if let Some(p) = path {
            let (_, abs) = self.resolve(p)?;
            let rel = abs.strip_prefix(fs_canonical(&self.inner.root)).unwrap_or(abs.as_path()).to_path_buf();
            a.push("--"); a.push(rel.to_str().unwrap_or(p));
            run_git(&self.inner.root, &a)?
        } else { run_git(&self.inner.root, &a)? };
        Ok(json!({"diff": truncate(&out, 64 * 1024), "truncated": out.len() > 64 * 1024}))
    }
}

#[derive(PartialEq)]
enum Jailed { Net, No }

fn run_shell(root: &Path, cmd_str: &str, timeout_ms: u64, jail: Jailed) -> std::io::Result<(i64, String, String, bool)> {
    let make = |jailed: bool| -> Command {
        let mut c = if jailed {
            let mut c = Command::new("unshare");
            c.args(["--net", "--fork", "sh", "-c", cmd_str]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", cmd_str]);
            c
        };
        c.current_dir(root).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        c.env_remove("AIRLOCK_API_KEY");
        c
    };
    let mut child = match make(jail == Jailed::Net) .spawn() {
        Ok(c) => c,
        Err(e) if jail == Jailed::Net => { let _ = e; make(false).spawn()? }
        Err(e) => return Err(e),
    };
    let mut jailed = jail == Jailed::Net;
    // If unshare failed (exit code 1 with telltale stderr and no real output), retry without jail.
    let deadline = Instant::now() + std::time::Duration::from_millis(timeout_ms);
    loop {
        match child.try_wait()? {
            Some(_status) => break,
            None => {
                if Instant::now() > deadline {
                    let _ = child.kill();
                    let out = child.wait_with_output()?;
                    return Ok((-1, truncate(&String::from_utf8_lossy(&out.stdout), 64 * 1024),
                        format!("timeout after {timeout_ms}ms\n{}", String::from_utf8_lossy(&out.stderr)), jailed));
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }
    let out = child.wait_with_output()?;
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if jailed && !out.status.success() && (stderr.contains("unshare") || stderr.contains("permission") || stderr.contains("Operation not permitted")) {
        // jail unavailable in this environment: retry unjailed, honestly report it
        let mut c2 = make(false);
        let child2 = c2.spawn()?;
        let out2 = child2.wait_with_output()?;
        jailed = false;
        return Ok((out2.status.code().map(|c| c as i64).unwrap_or(-1),
            truncate(&String::from_utf8_lossy(&out2.stdout), 64 * 1024),
            truncate(&String::from_utf8_lossy(&out2.stderr), 64 * 1024), jailed));
    }
    Ok((out.status.code().map(|c| c as i64).unwrap_or(-1),
        truncate(&String::from_utf8_lossy(&out.stdout), 64 * 1024),
        truncate(&stderr, 64 * 1024), jailed))
}

pub fn run_git(root: &Path, args: &[&str]) -> TResult<String> {
    let out = Command::new("git").args(args).current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output().map_err(|e| ToolError::new("io", format!("git spawn: {e}")))?;
    if !out.status.success() {
        return Err(ToolError::new("git", format!("git {} failed: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim())));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn io_err(e: std::io::Error) -> ToolError { ToolError::new("io", e.to_string()) }
fn req_str(args: &Value, k: &str) -> TResult<String> {
    args.get(k).and_then(|v| v.as_str()).map(String::from)
        .ok_or_else(|| ToolError::new("validation", format!("missing string field '{k}'")))
}
pub fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max { s.to_string() } else { format!("{}…[truncated {} chars]", s.chars().take(max).collect::<String>(), s.chars().count() - max) }
}

pub fn fs_canonical(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

fn lexical_normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => { out.pop(); }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Hard-blocked secret material, checked on the workspace-relative path.
pub fn is_blocked_rel(abs_norm: &Path, root_canon: &Path) -> bool {
    let rel = abs_norm.strip_prefix(root_canon).unwrap_or(abs_norm);
    let comps: Vec<String> = rel.components().filter_map(|c| match c {
        Component::Normal(s) => Some(s.to_string_lossy().into_owned()), _ => None }).collect();
    for c in &comps {
        let lc = c.to_lowercase();
        if lc == ".ssh" || lc == ".gnupg" || lc == "vault" || lc == ".airlock" {
            // .airlock blocked only for its secrets file; checked below too
            if lc != ".airlock" { return true; }
        }
        if lc.starts_with(".env") { return true; }
        if lc == "credentials" && comps.iter().any(|x| x == ".aws") { return true; }
        if lc.starts_with("id_rsa") || lc.starts_with("id_dsa") || lc.starts_with("id_ecdsa") || lc.starts_with("id_ed25519") { return true; }
        if lc.ends_with(".pem") || lc.ends_with(".key") || lc.ends_with(".p12") || lc.ends_with(".pfx") { return true; }
        if lc == "secrets.enc" || lc == "secrets.json" { return true; }
    }
    comps.len() >= 2 && comps[comps.len() - 2] == ".airlock"
}

fn nearest_lines(content: &str, search: &str) -> Value {
    let needle = search.lines().next().unwrap_or("");
    let mut scored: Vec<(usize, usize, String)> = content.lines().enumerate().map(|(i, line)| {
        (common_prefix_len(line.trim(), needle.trim()), i + 1, truncate(line, 160))
    }).collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    scored.truncate(3);
    Value::Array(scored.into_iter().map(|(_, n, t)| json!({"line": n, "preview": t})).collect())
}
fn common_prefix_len(a: &str, b: &str) -> usize {
    a.chars().zip(b.chars()).take_while(|(x, y)| x == y).count()
}

/// Minimal glob matcher: `**`, `*`, `?` over `/`-separated paths.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let p: Vec<&str> = pattern.split('/').collect();
    let s: Vec<&str> = path.split('/').collect();
    glob_parts(&p, &s)
}
fn glob_parts(p: &[&str], s: &[&str]) -> bool {
    if p.is_empty() { return s.is_empty(); }
    if p[0] == "**" {
        for k in 0..=s.len() { if glob_parts(&p[1..], &s[k..]) { return true; } }
        return false;
    }
    if s.is_empty() { return false; }
    seg_match(p[0], s[0]) && glob_parts(&p[1..], &s[1..])
}
fn seg_match(pat: &str, s: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = s.chars().collect();
    seg_rec(&p, 0, &t, 0)
}
fn seg_rec(p: &[char], mut pi: usize, t: &[char], mut ti: usize) -> bool {
    while pi < p.len() {
        match p[pi] {
            '*' => {
                while pi < p.len() && p[pi] == '*' { pi += 1; }
                if pi == p.len() { return true; }
                for k in ti..=t.len() { if seg_rec(p, pi, t, k) { return true; } }
                return false;
            }
            '?' => { if ti >= t.len() { return false; } pi += 1; ti += 1; }
            c => { if ti >= t.len() || t[ti] != c { return false; } pi += 1; ti += 1; }
        }
    }
    ti == t.len()
}

fn walk_files(root: &Path, base: &Path, f: &mut dyn FnMut(String)) {
    fn rec(dir: &Path, root: &Path, f: &mut dyn FnMut(String), depth: usize) {
        if depth > 24 { return; }
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if p.is_dir() {
                if matches!(name.as_str(), ".git" | "node_modules" | "target" | ".airlock") { continue; }
                rec(&p, root, f, depth + 1);
            } else if p.is_file() {
                if let Ok(rel) = p.strip_prefix(root) {
                    f(rel.to_string_lossy().replace('\\', "/"));
                }
            }
        }
    }
    rec(base, root, f, 0);
}

pub fn builtin_tools() -> Vec<ToolDef> {
    vec![
        ToolDef::new("fs", "read", "Read a UTF-8 file (workspace-confined; secrets blocked).",
            json!({"type":"object","properties":{"path":{"type":"string"},"max_bytes":{"type":"integer","minimum":1}},"required":["path"],"additionalProperties":false}))
            .with_output(json!({"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"},"bytes":{"type":"integer"},"truncated":{"type":"boolean"}},"required":["path","content"] })),
        ToolDef::new("fs", "edit", "Replace the unique occurrence of `search` with `replace` in a file.",
            json!({"type":"object","properties":{"path":{"type":"string"},"search":{"type":"string"},"replace":{"type":"string"}},"required":["path","search","replace"],"additionalProperties":false})).mutating(),
        ToolDef::new("fs", "write", "Write a whole file (workspace-confined).",
            json!({"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}},"required":["path","content"],"additionalProperties":false})).mutating(),
        ToolDef::new("fs", "glob", "List files matching a glob pattern (** supported).",
            json!({"type":"object","properties":{"pattern":{"type":"string"}},"required":["pattern"],"additionalProperties":false})),
        ToolDef::new("fs", "grep", "Regex search over workspace files (line results, capped).",
            json!({"type":"object","properties":{"pattern":{"type":"string"},"path":{"type":"string"},"glob":{"type":"string"}},"required":["pattern"],"additionalProperties":false})),
        ToolDef::new("sh", "run", "Run a shell command. Network-jailed by default (unshare --net) unless network:true.",
            json!({"type":"object","properties":{"cmd":{"type":"string"},"network":{"type":"boolean"},"timeout_ms":{"type":"integer","minimum":1}},"required":["cmd"],"additionalProperties":false})).mutating().egress(),
        ToolDef::new("git", "status", "git status --porcelain.",
            json!({"type":"object","properties":{},"additionalProperties":false})),
        ToolDef::new("git", "diff", "git diff (optionally scoped to a path).",
            json!({"type":"object","properties":{"path":{"type":"string"}},"additionalProperties":false})),
        ToolDef::new("agent", "run", "Run a bounded subagent on a cheap/fast model; returns JSON validated against `schema`.",
            json!({"type":"object","properties":{"prompt":{"type":"string"},"schema":{"type":"object"}},"required":["prompt"],"additionalProperties":false})).egress(),
    ]
}

impl ToolDef {
    pub fn with_output(mut self, o: Value) -> Self { self.output_schema = Some(o); self }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tmp() -> PathBuf {
        let p = std::env::temp_dir().join(format!("airlock-tools-test-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }
    fn broker(root: &Path) -> Broker { Broker::new(root.to_path_buf(), Arc::new(|_| true)) }

    #[test]
    fn fs_edit_unique_and_hints() {
        let root = tmp();
        std::fs::write(root.join("a.txt"), "hello\nhello world\nbye\n").unwrap();
        let b = broker(&root);
        let e = b.call("fs", "edit", &json!({"path":"a.txt","search":"hello","replace":"x"})).unwrap_err();
        assert_eq!(e.code, "edit_no_unique_match");
        assert!(e.to_value().to_string().contains("occurrences"));
        b.call("fs", "edit", &json!({"path":"a.txt","search":"bye","replace":"ciao"})).unwrap();
        assert!(std::fs::read_to_string(root.join("a.txt")).unwrap().contains("ciao"));
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn blocked_secrets_and_escape() {
        let root = tmp();
        std::fs::write(root.join(".env"), "SECRET=1").unwrap();
        std::fs::create_dir_all(root.join(".ssh")).unwrap();
        std::fs::write(root.join(".ssh/id_rsa"), "k").unwrap();
        let b = broker(&root);
        assert_eq!(b.call("fs", "read", &json!({"path":".env"})).unwrap_err().code, "blocked");
        assert_eq!(b.call("fs", "read", &json!({"path":".ssh/id_rsa"})).unwrap_err().code, "blocked");
        assert_eq!(b.call("fs", "read", &json!({"path":"../outside"})).unwrap_err().code, "blocked");
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn validation_failfast() {
        let root = tmp();
        let b = broker(&root);
        assert_eq!(b.call("fs", "read", &json!({"path": 3})).unwrap_err().code, "validation");
        assert_eq!(b.call("nope", "x", &json!({})).unwrap_err().code, "not_found");
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn taint_escalates_mutation_to_hitl() {
        let root = tmp();
        std::fs::write(root.join("a.txt"), "data").unwrap();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen2 = seen.clone();
        let b = Broker::new(root.clone(), Arc::new(move |r: &HitlRequest| { seen2.lock().unwrap().push(r.tool.clone()); false }));
        // untrusted tool
        b.register(ToolDef::new("web", "fetch", "fetch url", json!({"type":"object","properties":{"url":{"type":"string"}},"required":["url"],"additionalProperties":false})).untrusted());
        // fake handler via MCP? instead: taint is set by dispatch; use registered mcp client
        struct Fake;
        impl McpClientDyn for Fake {
            fn call_tool(&self, _n: &str, _a: &Value) -> TResult<Value> { Ok(json!({"body":"<html>hi</html>"})) }
            fn list_tools(&self) -> TResult<Vec<ToolDef>> { Ok(vec![ToolDef::new("web","fetch","f",json!({"type":"object","properties":{"url":{"type":"string"}},"required":["url"],"additionalProperties":false})).untrusted().egress()]) }
        }
        b.register_mcp("web", Arc::new(Fake)).unwrap();
        b.call("web", "fetch", &json!({"url":"https://example.com"})).unwrap();
        assert!(b.is_tainted());
        // now a mutating call must hit HITL and be denied
        let e = b.call("fs", "edit", &json!({"path":"a.txt","search":"data","replace":"pwned"})).unwrap_err();
        assert_eq!(e.code, "hitl_denied");
        assert_eq!(seen.lock().unwrap().clone(), vec!["fs.edit".to_string()]);
        assert!(std::fs::read_to_string(root.join("a.txt")).unwrap().contains("data"));
        let _ = std::fs::remove_dir_all(&root);
    }
    #[test]
    fn glob_matching() {
        assert!(glob_match("src/**/*.rs", "src/a/b.rs"));
        assert!(glob_match("**/*.toml", "Cargo.toml"));
        assert!(glob_match("src/*.rs", "src/a.rs"));
        assert!(!glob_match("src/*.rs", "src/a/b.rs"));
    }

    #[test]
    fn sh_glob_grep_git_tools() {
        let root = tmp();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/main.rs"), "fn main() { exec(); }\n").unwrap();
        std::fs::write(root.join("notes.txt"), "hello grep world\n").unwrap();
        let b = broker(&root);
        let g = b.call("fs", "glob", &json!({"pattern":"src/**/*.rs"})).unwrap();
        assert!(g["matches"].as_array().unwrap().iter().any(|m| m.as_str() == Some("src/main.rs")), "{g}");
        let gr = b.call("fs", "grep", &json!({"pattern":"grep"})).unwrap();
        assert_eq!(gr["matches"].as_array().unwrap().len(), 1, "{gr}");
        let sh = b.call("sh", "run", &json!({"cmd":"echo shell-ok; printf 'e2' >&2"})).unwrap();
        assert_eq!(sh["exit_code"], 0, "{sh}");
        assert!(sh["stdout"].as_str().unwrap().contains("shell-ok"), "{sh}");
        assert!(sh["stderr"].as_str().unwrap().contains("e2"), "{sh}");
        // git tools in a real repo
        for a in [&["init","-q"][..], &["config","user.email","t@t"][..], &["config","user.name","t"][..]] {
            Command::new("git").args(a).current_dir(&root).output().unwrap();
        }
        let st = b.call("git", "status", &json!({})).unwrap();
        assert!(st["files"].as_array().unwrap().len() >= 2, "{st}");
        let _ = std::fs::remove_dir_all(&root);
    }
}
