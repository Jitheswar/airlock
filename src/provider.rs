//! Multi-provider routing over the Canonical IR, 3-lane auth, and the
//! Subscription CLI Bridge command construction.
//!
//! Lane 1 — Direct HTTP API keys (vault-backed, never sent to guest code).
//! Lane 2 — OAuth/Device Flow (GitHub Copilot device flow, token in vault).
//! Lane 3 — Subscription CLIs pointed at our one-tool MCP server with their
//!           built-in tools disabled (see `bridge_command`).
//!
//! Failover: the IR is recompiled per request, so a 429/5xx cooldown simply
//! moves to the next endpoint in the chain with no history translation loss.

use crate::error::{ToolError, TResult};
use crate::ir::{compile, parse_response, CompileOpts, Effort, Msg, Speed, ThinkingMode, WireKind};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use crate::profiles::{ModelProfile, Profiles};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct ProviderInfo {
    pub id: &'static str,
    pub kind: WireKind,
    pub default_base: &'static str,
    pub default_model: &'static str,
    pub fast_model: &'static str,
    pub env_var: &'static str,
}

pub fn catalogue() -> Vec<ProviderInfo> {
    vec![
        ProviderInfo { id: "anthropic", kind: WireKind::Anthropic, default_base: "https://api.anthropic.com/v1", default_model: "claude-sonnet-4-5", fast_model: "claude-haiku-4-5", env_var: "ANTHROPIC_API_KEY" },
        ProviderInfo { id: "openai", kind: WireKind::OpenAiCompat, default_base: "https://api.openai.com/v1", default_model: "gpt-5", fast_model: "gpt-5-mini", env_var: "OPENAI_API_KEY" },
        ProviderInfo { id: "grok", kind: WireKind::OpenAiCompat, default_base: "https://api.x.ai/v1", default_model: "grok-4", fast_model: "grok-4-fast", env_var: "XAI_API_KEY" },
        ProviderInfo { id: "glm", kind: WireKind::OpenAiCompat, default_base: "https://api.z.ai/api/paas/v4", default_model: "glm-4.6", fast_model: "glm-4.5-air", env_var: "GLM_API_KEY" },
        ProviderInfo { id: "minimax", kind: WireKind::OpenAiCompat, default_base: "https://api.minimax.io/v1", default_model: "MiniMax-M2", fast_model: "MiniMax-M2.1-lightning", env_var: "MINIMAX_API_KEY" },
        ProviderInfo { id: "openrouter", kind: WireKind::OpenAiCompat, default_base: "https://openrouter.ai/api/v1", default_model: "anthropic/claude-sonnet-4.5", fast_model: "openai/gpt-5-mini", env_var: "OPENROUTER_API_KEY" },
        ProviderInfo { id: "gemini", kind: WireKind::Gemini, default_base: "https://generativelanguage.googleapis.com/v1beta", default_model: "gemini-2.5-pro", fast_model: "gemini-2.5-flash", env_var: "GEMINI_API_KEY" },
        ProviderInfo { id: "copilot", kind: WireKind::OpenAiCompat, default_base: "https://api.githubcopilot.com", default_model: "gpt-5", fast_model: "gpt-5-mini", env_var: "COPILOT_TOKEN" },
        ProviderInfo { id: "muse", kind: WireKind::OpenAiCompat, default_base: "https://api.muse.ai/v1", default_model: "muse-1", fast_model: "muse-1-mini", env_var: "MUSE_API_KEY" },
    ]
}
pub fn provider_info(id: &str) -> Option<ProviderInfo> { catalogue().into_iter().find(|p| p.id == id) }

pub use crate::ir::ProviderCapabilities;

/// Declarative capability matrix resolved per (provider, model) in the
/// registry. No hardcoded wire hacks live in the adapters: they only read
/// these flags. Model-name checks here are about *declaring* what a model
/// supports, not about shaping JSON in the compiler.
pub fn capabilities_for(provider: &str, model: &str) -> ProviderCapabilities {
    let m = model.to_ascii_lowercase();
    match provider {
        "anthropic" => {
            let frontier = m.contains("4.7") || m.contains("claude-5") || m.contains("opus-5")
                || m.contains("sonnet-5") || m.contains("claude-4.7");
            if frontier { ProviderCapabilities::claude_frontier() }
            else { ProviderCapabilities { cache_safe_effort_switch: true, ..ProviderCapabilities::openai_chat() } }
        }
        "openai" => {
            if m.contains("gpt-6") || m.contains("codex") { ProviderCapabilities::openai_responses() }
            else { ProviderCapabilities::openai_chat() }
        }
        "gemini" => ProviderCapabilities::gemini(),
        // Grok, GLM, MiniMax, Muse, OpenRouter, Copilot: strict compatible
        // endpoints that reject reasoning/speed fields with HTTP 400.
        _ => ProviderCapabilities::strict_compat(),
    }
}

#[derive(Debug, Clone)]
pub struct Endpoint {
    pub provider: String,
    pub kind: WireKind,
    pub base: String,
    pub model: String,
    pub fast_model: Option<String>,
    pub api_key: String,
    /// Capability matrix for this exact model (registry-resolved).
    pub caps: ProviderCapabilities,
}

impl Endpoint {
    pub fn url(&self) -> String {
        match self.kind {
            WireKind::Anthropic => format!("{}/messages", self.base.trim_end_matches('/')),
            WireKind::OpenAiCompat => {
                if self.base.contains("/chat/completions") { self.base.clone() }
                else { format!("{}/chat/completions", self.base.trim_end_matches('/')) }
            }
            WireKind::Gemini => format!("{}/models/{}:generateContent", self.base.trim_end_matches('/'), self.model),
        }
    }
    pub fn headers(&self) -> Vec<(String, String)> {
        match self.kind {
            WireKind::Anthropic => vec![
                ("x-api-key".into(), self.api_key.clone()),
                ("anthropic-version".into(), "2023-06-01".into()),
                ("content-type".into(), "application/json".into()),
            ],
            WireKind::Gemini => vec![
                ("x-goog-api-key".into(), self.api_key.clone()),
                ("content-type".into(), "application/json".into()),
            ],
            WireKind::OpenAiCompat => vec![
                ("authorization".into(), format!("Bearer {}", self.api_key)),
                ("content-type".into(), "application/json".into()),
            ],
        }
    }
    pub fn fast(&self) -> Endpoint {
        let mut e = self.clone();
        if let Some(fm) = &self.fast_model { e.model = fm.clone(); }
        e
    }
}

pub trait HttpTransport: Send + Sync {
    /// returns (status, parsed_json_or_null, raw_text)
    fn post_json(&self, url: &str, body: &Value, headers: &[(String, String)]) -> TResult<(u16, Value, String)>;
}

pub struct ReqwestTransport;
impl HttpTransport for ReqwestTransport {
    fn post_json(&self, url: &str, body: &Value, headers: &[(String, String)]) -> TResult<(u16, Value, String)> {
        let client = reqwest::blocking::Client::builder().timeout(Duration::from_secs(600)).build()
            .map_err(|e| ToolError::retry("provider_http", e.to_string()))?;
        let mut req = client.post(url);
        for (k, v) in headers { req = req.header(k.as_str(), v.as_str()); }
        let resp = req.json(body).send().map_err(|e| ToolError::retry("provider_http", e.to_string()))?;
        let status = resp.status().as_u16();
        let text = resp.text().map_err(|e| ToolError::retry("provider_http", e.to_string()))?;
        let parsed = serde_json::from_str(&text).unwrap_or(Value::Null);
        Ok((status, parsed, text))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FailoverHit { pub from: usize, pub to: usize, pub status: u16, pub provider: String }

/// Per-request native-control overrides. `None` means "use the resolved
/// per-model profile" (the normal path); `Some` is a bench ablation that
/// changes exactly one variable for one run.
#[derive(Debug, Clone, Default)]
pub struct CompleteOpts {
    pub effort_override: Option<Effort>,
    pub thinking_override: Option<ThinkingMode>,
    /// Independent speed axis (None = profile default / standard).
    pub speed: Option<Speed>,
    /// Capability matrix override (None = registry-resolved per endpoint).
    pub caps: Option<ProviderCapabilities>,
    pub previous_response_id: Option<String>,
    pub steering_queue: Vec<String>,
}

pub struct ProviderChain {
    pub endpoints: Vec<Endpoint>,
    transport: std::sync::Arc<dyn HttpTransport>,
    cooldown_until: Mutex<HashMap<usize, Instant>>,
    profiles: Profiles,
}

impl ProviderChain {
    pub fn new(endpoints: Vec<Endpoint>) -> Self {
        Self { endpoints, transport: std::sync::Arc::new(ReqwestTransport), cooldown_until: Mutex::new(HashMap::new()), profiles: Profiles::empty() }
    }
    pub fn with_transport(endpoints: Vec<Endpoint>, t: std::sync::Arc<dyn HttpTransport>) -> Self {
        Self { endpoints, transport: t, cooldown_until: Mutex::new(HashMap::new()), profiles: Profiles::empty() }
    }
    pub fn with_profiles(mut self, profiles: Profiles) -> Self { self.profiles = profiles; self }
    pub fn profiles(&self) -> &Profiles { &self.profiles }
    /// Effective profile for one endpoint's model (config > tier default).
    pub fn profile_for(&self, model: &str) -> ModelProfile { self.profiles.resolve(model) }
    /// Profile of the chain's primary endpoint — drives prompt selection.
    pub fn primary_profile(&self) -> ModelProfile {
        match self.endpoints.first() {
            Some(ep) => self.profile_for(&ep.model),
            None => ModelProfile::tier_default(""),
        }
    }
    /// Capability matrix of the primary endpoint — drives safe routing dials.
    pub fn primary_caps(&self) -> ProviderCapabilities {
        self.endpoints.first().map(|e| e.caps).unwrap_or_else(ProviderCapabilities::claude_frontier)
    }
    pub fn fast_chain(&self) -> ProviderChain {
        ProviderChain::with_transport(self.endpoints.iter().map(|e| e.fast()).collect(), self.transport.clone())
            .with_profiles(self.profiles.clone())
    }
    pub fn is_cooling(&self, idx: usize) -> bool {
        self.cooldown_until.lock().unwrap().get(&idx).map(|t| *t > Instant::now()).unwrap_or(false)
    }
    fn cool(&self, idx: usize, secs: u64) {
        self.cooldown_until.lock().unwrap().insert(idx, Instant::now() + Duration::from_secs(secs));
    }

    pub fn complete(&self, msgs: &[Msg], signatures: &[String], opts: CompleteOpts) -> Result<(Msg, Vec<FailoverHit>), ToolError> {
        let mut hits = Vec::new();
        let mut last_err: Option<ToolError> = None;
        for (idx, ep) in self.endpoints.iter().enumerate() {
            if self.is_cooling(idx) {
                hits.push(FailoverHit { from: idx, to: idx, status: 429, provider: ep.provider.clone() });
                continue;
            }
            let prof = self.profiles.resolve(&ep.model);
            let effort = opts.effort_override.unwrap_or(prof.default_effort);
            let thinking_mode = opts.thinking_override.unwrap_or(prof.thinking_mode);
            let caps = opts.caps.unwrap_or(ep.caps);
            let wire = CompileOpts {
                model: ep.model.clone(), effort, thinking_mode,
                tool_signatures: signatures.to_vec(), max_tokens: 8192, caps,
                speed: opts.speed.unwrap_or_default(),
                previous_response_id: opts.previous_response_id.clone(),
                steering_queue: opts.steering_queue.clone(),
            };
            let body = compile(ep.kind, msgs, &wire);
            match self.transport.post_json(&ep.url(), &body, &ep.headers()) {
                Ok((status, parsed, raw)) => {
                    if (200..300).contains(&status) {
                        match parse_response(ep.kind, &parsed) {
                            Some(m) => return Ok((m, hits)),
                            None => {
                                last_err = Some(ToolError::retry("provider_parse", format!("empty/unparseable {} response: {}", ep.provider, crate::tools::truncate(&raw, 300))));
                            }
                        }
                    } else if status == 429 || status >= 500 {
                        self.cool(idx, if status == 429 { 30 } else { 10 });
                        last_err = Some(ToolError::retry("provider_rate_limited", format!("{} HTTP {status}: {}", ep.provider, crate::tools::truncate(&raw, 300))));
                        if idx + 1 < self.endpoints.len() {
                            hits.push(FailoverHit { from: idx, to: idx + 1, status, provider: ep.provider.clone() });
                        }
                        continue;
                    } else {
                        return Err(ToolError::new("provider_http", format!("{} HTTP {status}: {}", ep.provider, crate::tools::truncate(&raw, 500))));
                    }
                }
                Err(e) => {
                    last_err = Some(e);
                    self.cool(idx, 10);
                    if idx + 1 < self.endpoints.len() {
                        hits.push(FailoverHit { from: idx, to: idx + 1, status: 0, provider: ep.provider.clone() });
                    }
                    continue;
                }
            }
        }
        Err(last_err.unwrap_or_else(|| ToolError::retry("provider_chain", "all endpoints exhausted (cooldown)")))
    }
}

// ---------------- Vault: OS Keychain (secret-tool) with AES-256-GCM fallback ----------------

/// CSPRNG bytes from the OS (no rand-crate version surface).
pub fn fill_random(buf: &mut [u8]) {
    use std::io::Read as _;
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(buf).is_ok() { return; }
    }
    // fallback (essentially unreachable on Linux): time/pid mix
    let seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    for (i, b) in buf.iter_mut().enumerate() {
        *b = ((seed >> ((i % 8) * 8)) ^ (std::process::id() as u128) ^ (i as u128 * 0x9e37)) as u8;
    }
}

pub struct Vault { dir: PathBuf }

impl Vault {
    pub fn new(dir: PathBuf) -> Self { Self { dir } }
    pub fn default_dir() -> PathBuf {
        if let Ok(x) = std::env::var("XDG_CONFIG_HOME") { if !x.is_empty() { return PathBuf::from(x).join("airlock"); } }
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        PathBuf::from(home).join(".config").join("airlock")
    }
    fn keychain_available(&self) -> bool {
        Command::new("secret-tool").arg("--version").stdout(Stdio::null()).stderr(Stdio::null())
            .status().map(|s| s.success()).unwrap_or(false)
    }
    fn kc_store(&self, name: &str, secret: &str) -> bool {
        let mut c = match Command::new("secret-tool").args(["store", "--label", "airlock", "service", "airlock", "account", name])
            .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() { Ok(c) => c, Err(_) => return false };
        if c.stdin.as_mut().map(|w| w.write_all(secret.as_bytes()).is_ok()).unwrap_or(false) {
            c.wait().map(|s| s.success()).unwrap_or(false)
        } else { false }
    }
    fn kc_get(&self, name: &str) -> Option<String> {
        let out = Command::new("secret-tool").args(["lookup", "service", "airlock", "account", name])
            .output().ok()?;
        if out.status.success() { Some(String::from_utf8_lossy(&out.stdout).trim_end_matches(['\n', '\r']).to_string()) } else { None }
    }
    fn kc_delete(&self, name: &str) -> bool {
        Command::new("secret-tool").args(["clear", "service", "airlock", "account", name])
            .stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
    }
    fn master_key(&self) -> TResult<Vec<u8>> {
        std::fs::create_dir_all(&self.dir).map_err(|e| ToolError::new("vault", e.to_string()))?;
        let p = self.dir.join("master.key");
        if p.exists() {
            let b = std::fs::read(&p).map_err(|e| ToolError::new("vault", e.to_string()))?;
            if b.len() == 32 { return Ok(b); }
        }
        let mut key = vec![0u8; 32];
        fill_random(&mut key);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&p)
                .map_err(|e| ToolError::new("vault", e.to_string()))?;
            f.write_all(&key).map_err(|e| ToolError::new("vault", e.to_string()))?;
        }
        #[cfg(not(unix))]
        std::fs::write(&p, &key).map_err(|e| ToolError::new("vault", e.to_string()))?;
        Ok(key)
    }
    fn enc_file(&self) -> PathBuf { self.dir.join("secrets.enc") }
    fn load_enc(&self) -> HashMap<String, String> {
        std::fs::read(self.enc_file()).ok()
            .and_then(|b| {
                let v: Value = serde_json::from_slice(&b).ok()?;
                let map = v.as_object()?;
                Some(map.iter().filter_map(|(k, val)| val.as_str().map(|s| (k.clone(), s.to_string()))).collect())
            }).unwrap_or_default()
    }
    fn save_enc(&self, m: &HashMap<String, String>) -> TResult<()> {
        std::fs::create_dir_all(&self.dir).map_err(|e| ToolError::new("vault", e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(self.enc_file())
                .map_err(|e| ToolError::new("vault", e.to_string()))?;
            f.write_all(serde_json::to_string(m).unwrap().as_bytes()).map_err(|e| ToolError::new("vault", e.to_string()))?;
        }
        #[cfg(not(unix))]
        std::fs::write(self.enc_file(), serde_json::to_string(m).unwrap()).map_err(|e| ToolError::new("vault", e.to_string()))?;
        Ok(())
    }
    fn enc_put(&self, name: &str, secret: &str) -> TResult<()> {
        use aes_gcm::{aead::{Aead, KeyInit}, Aes256Gcm};
        let key = self.master_key()?;
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| ToolError::new("vault", format!("key init: {e}")))?;
        let mut nonce = [0u8; 12];
        fill_random(&mut nonce);
        let nonce_arr = aes_gcm::Nonce::try_from(&nonce[..]).map_err(|e| ToolError::new("vault", format!("nonce: {e}")))?;
        let ct = cipher.encrypt(&nonce_arr, secret.as_bytes())
            .map_err(|e| ToolError::new("vault", format!("encrypt: {e}")))?;
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let mut blob = nonce.to_vec(); blob.extend_from_slice(&ct);
        let mut m = self.load_enc();
        m.insert(name.into(), B64.encode(blob));
        self.save_enc(&m)
    }
    fn enc_get(&self, name: &str) -> Option<String> {
        use aes_gcm::{aead::{Aead, KeyInit}, Aes256Gcm};
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let m = self.load_enc();
        let blob = B64.decode(m.get(name)?).ok()?;
        if blob.len() < 12 { return None; }
        let key = self.master_key().ok()?;
        let cipher = Aes256Gcm::new_from_slice(&key).ok()?;
        let nonce_arr = aes_gcm::Nonce::try_from(&blob[..12]).ok()?;
        let pt = cipher.decrypt(&nonce_arr, &blob[12..]).ok()?;
        String::from_utf8(pt).ok()
    }
    pub fn backend(&self) -> &'static str { if self.keychain_available() { "os-keychain" } else { "aes-256-gcm-file" } }
    pub fn store(&self, name: &str, secret: &str) -> TResult<&'static str> {
        if self.keychain_available() && self.kc_store(name, secret) { return Ok("os-keychain"); }
        self.enc_put(name, secret)?;
        Ok("aes-256-gcm-file")
    }
    pub fn get(&self, name: &str) -> Option<String> {
        if self.keychain_available() { if let Some(s) = self.kc_get(name) { return Some(s); } }
        self.enc_get(name)
    }
    pub fn delete(&self, name: &str) -> TResult<()> {
        if self.keychain_available() { self.kc_delete(name); }
        let mut m = self.load_enc();
        m.remove(name);
        self.save_enc(&m)
    }
    pub fn has(&self, name: &str) -> bool { self.get(name).is_some() }
    pub fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = self.load_enc().into_keys().collect();
        v.sort();
        v
    }
}

// ---------------- OAuth Device Flow (GitHub Copilot) ----------------
pub trait FormTransport: Send + Sync {
    fn post_form(&self, url: &str, fields: &[(String, String)]) -> TResult<(u16, Value)>;
}
pub struct ReqwestForm;
impl FormTransport for ReqwestForm {
    fn post_form(&self, url: &str, fields: &[(String, String)]) -> TResult<(u16, Value)> {
        let client = reqwest::blocking::Client::builder().timeout(Duration::from_secs(60)).build()
            .map_err(|e| ToolError::retry("oauth", e.to_string()))?;
        let resp = client.post(url).header("accept", "application/json").form(fields).send()
            .map_err(|e| ToolError::retry("oauth", e.to_string()))?;
        let status = resp.status().as_u16();
        let text = resp.text().map_err(|e| ToolError::retry("oauth", e.to_string()))?;
        Ok((status, serde_json::from_str(&text).unwrap_or(Value::Null)))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceCode {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub expires_in: u64,
    pub interval: u64,
}

pub struct DeviceFlow<'a> {
    pub client_id: String,
    pub transport: &'a dyn FormTransport,
}

impl<'a> DeviceFlow<'a> {
    pub fn github_copilot(transport: &'a dyn FormTransport) -> Self {
        // Public OAuth client id used by GitHub CLI/Copilot flows.
        Self { client_id: "Iv1.b507a08c87ecfe98".into(), transport }
    }
    pub fn start(&self) -> TResult<DeviceCode> {
        let fields = vec![("client_id".into(), self.client_id.clone()), ("scope".into(), "read:user".into())];
        let (status, v) = self.transport.post_form("https://github.com/login/device/code", &fields)?;
        if status != 200 { return Err(ToolError::new("oauth", format!("device/code HTTP {status}"))); }
        Ok(DeviceCode {
            device_code: v.get("device_code").and_then(|x| x.as_str()).unwrap_or("").into(),
            user_code: v.get("user_code").and_then(|x| x.as_str()).unwrap_or("").into(),
            verification_uri: v.get("verification_uri").and_then(|x| x.as_str()).unwrap_or("https://github.com/login/device").into(),
            expires_in: v.get("expires_in").and_then(|x| x.as_u64()).unwrap_or(900),
            interval: v.get("interval").and_then(|x| x.as_u64()).unwrap_or(5),
        })
    }
    /// Poll once. Returns Err(retryable) while pending, Ok(token) when ready.
    pub fn poll_once(&self, dc: &DeviceCode) -> TResult<String> {
        let fields = vec![
            ("client_id".into(), self.client_id.clone()),
            ("device_code".into(), dc.device_code.clone()),
            ("grant_type".into(), "urn:ietf:params:oauth:grant-type:device_code".into()),
        ];
        let (_status, v) = self.transport.post_form("https://github.com/login/oauth/access_token", &fields)?;
        if let Some(t) = v.get("access_token").and_then(|x| x.as_str()) { return Ok(t.into()); }
        let err = v.get("error").and_then(|x| x.as_str()).unwrap_or("unknown_error");
        match err {
            "authorization_pending" => Err(ToolError::retry("oauth_pending", "user has not authorized yet")),
            "slow_down" => Err(ToolError::retry("oauth_slow_down", format!("slow down; poll every {}s", dc.interval + 5))),
            "expired_token" => Err(ToolError::new("oauth_expired", "device code expired")),
            "access_denied" => Err(ToolError::new("oauth_denied", "user denied authorization")),
            other => Err(ToolError::new("oauth", format!("token endpoint error: {other}"))),
        }
    }
    pub fn wait_for_token(&self, dc: &DeviceCode, sleep: &dyn Fn(u64)) -> TResult<String> {
        let deadline = Instant::now() + Duration::from_secs(dc.expires_in);
        let mut interval = dc.interval.max(1);
        loop {
            match self.poll_once(dc) {
                Ok(t) => return Ok(t),
                Err(e) if e.code == "oauth_slow_down" => { interval += 5; }
                Err(e) if e.retryable => {}
                Err(e) => return Err(e),
            }
            if Instant::now() > deadline { return Err(ToolError::new("oauth_expired", "device flow timed out")); }
            sleep(interval);
        }
    }
}

// ---------------- Lane 3: Subscription CLI Bridge ----------------
/// Build (program, args) for a subscription CLI pointed at our MCP server
/// with built-in tools disabled. `mcp_config` is a JSON file written by
/// `write_bridge_mcp_config`.
pub fn bridge_command(cli: &str, mcp_config: &Path, prompt: &str, server_bin: &str, root: &Path) -> TResult<(String, Vec<String>)> {
    let cfg = mcp_config.to_string_lossy().into_owned();
    match cli {
        "claude" => Ok(("claude".into(), vec![
            "-p".into(), prompt.into(),
            "--strict-mcp-config".into(), "--mcp-config".into(), cfg,
            "--allowedTools".into(), "mcp__airlock__exec".into(),
            "--disallowedTools".into(), "Bash,Edit,Read,Write,WebFetch,WebSearch,NotebookEdit".into(),
        ])),
        "codex" => Ok(("codex".into(), vec![
            "exec".into(), prompt.into(),
            "-c".into(), format!("mcp_servers.airlock.command=\"{server_bin}\""),
            "-c".into(), "mcp_servers.airlock.args=[\"__mcp-serve\"]".into(),
            "-c".into(), format!("mcp_servers.airlock.env.AIRLOCK_ROOT=\"{}\"", root.display()),
            "--sandbox".into(), "read-only".into(),
        ])),
        "opencode" => Ok(("opencode".into(), vec![
            "run".into(), prompt.into(),
            "--agent".into(), "airlock".into(),
        ])),
        _ => Err(ToolError::new("validation", format!("unknown bridge CLI {cli:?} (claude|codex|opencode)"))),
    }
}

pub fn write_bridge_mcp_config(dir: &Path, server_bin: &str, root: &Path) -> TResult<PathBuf> {
    write_bridge_mcp_config_with_hitl(dir, server_bin, root, "deny")
}

/// Bridge MCP config carrying the caller's HITL policy so the spawned
/// `__mcp-serve` enforces the same approval stance as the parent session
/// (its stdin is protocol, so interactive prompting is impossible there;
/// "deny" fails closed on tainted mutations).
pub fn write_bridge_mcp_config_with_hitl(dir: &Path, server_bin: &str, root: &Path, hitl: &str) -> TResult<PathBuf> {
    std::fs::create_dir_all(dir).map_err(|e| ToolError::new("io", e.to_string()))?;
    let cfg = json!({"mcpServers": {"airlock": {
        "command": server_bin,
        "args": ["__mcp-serve", "--root", root.to_string_lossy(), "--hitl", hitl],
    }}});
    let p = dir.join("bridge-mcp.json");
    std::fs::write(&p, serde_json::to_string_pretty(&cfg).unwrap()).map_err(|e| ToolError::new("io", e.to_string()))?;
    Ok(p)
}

pub fn run_bridge(cli: &str, args: &[String]) -> TResult<String> {
    let out = Command::new(cli).args(args).output()
        .map_err(|e| ToolError::retry("bridge_spawn", format!("spawn {cli}: {e}")))?;
    Ok(format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

#[cfg(test)]
mod tests {
    use super::*;
    struct MockT(Vec<(u16, Value)>);
    impl HttpTransport for MockT {
        fn post_json(&self, _u: &str, _b: &Value, _h: &[(String, String)]) -> TResult<(u16, Value, String)> {
            let (s, v) = self.0.first().cloned().unwrap_or((500, Value::Null));
            // per-endpoint behavior keyed by call count is encoded by tests using separate mocks
            Ok((s, v.clone(), v.to_string()))
        }
    }
    struct SeqMock { calls: Mutex<Vec<String>>, plan: Vec<(u16, Value)> }
    impl HttpTransport for SeqMock {
        fn post_json(&self, url: &str, _b: &Value, _h: &[(String, String)]) -> TResult<(u16, Value, String)> {
            let mut c = self.calls.lock().unwrap();
            let i = c.len().min(self.plan.len() - 1);
            c.push(url.to_string());
            let (s, v) = self.plan[i].clone();
            Ok((s, v.clone(), v.to_string()))
        }
    }
    fn ep(provider: &str, base: &str, model: &str) -> Endpoint {
        Endpoint { provider: provider.into(), kind: WireKind::OpenAiCompat, base: base.into(), model: model.into(), fast_model: Some("fast".into()), api_key: "k".into(), caps: capabilities_for(provider, model) }
    }
    #[test]
    fn failover_on_429_to_next_endpoint() {
        let mock = std::sync::Arc::new(SeqMock { calls: Mutex::new(vec![]), plan: vec![
            (429, json!({"error":"slow down"})),
            (200, json!({"choices":[{"message":{"content":"hello","tool_calls":[]}}]})),
        ]});
        let chain = ProviderChain::with_transport(vec![ep("openai", "https://a/v1", "m1"), ep("grok", "https://b/v1", "m2")], mock);
        let msgs = vec![Msg::system("s"), Msg::user("hi")];
        let (m, hits) = chain.complete(&msgs, &[], CompleteOpts { effort_override: Some(Effort::Low), thinking_override: None, ..Default::default() }).unwrap();
        assert_eq!(m.text_only(), "hello");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].status, 429);
        assert!(chain.is_cooling(0));
    }
    #[test]
    fn failover_exhaustion_is_retryable() {
        let mock = std::sync::Arc::new(MockT(vec![(503, json!({}))]));
        let chain = ProviderChain::with_transport(vec![ep("openai", "https://a/v1", "m")], mock);
        let msgs = vec![Msg::user("hi")];
        let e = chain.complete(&msgs, &[], CompleteOpts { effort_override: Some(Effort::Low), thinking_override: None, ..Default::default() }).unwrap_err();
        assert!(e.retryable);
    }
    #[test]
    fn vault_aes_gcm_roundtrip() {
        let dir = std::env::temp_dir().join(format!("airlock-vault-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let v = Vault::new(dir.clone());
        // force file backend path regardless of host keychain presence by direct enc methods
        v.enc_put("test", "s3cret").unwrap();
        assert_eq!(v.enc_get("test").unwrap(), "s3cret");
        // ciphertext on disk must not contain plaintext
        let raw = std::fs::read_to_string(v.enc_file()).unwrap();
        assert!(!raw.contains("s3cret"));
        let _ = std::fs::remove_dir_all(&dir);
    }
    struct FakeForm(Vec<Value>);
    impl FormTransport for FakeForm {
        fn post_form(&self, _u: &str, _f: &[(String, String)]) -> TResult<(u16, Value)> {
            Ok((200, self.0.first().cloned().unwrap_or(Value::Null)))
        }
    }
    #[test]
    fn device_flow_parses_pending_and_token() {
        let pending = FakeForm(vec![json!({"error":"authorization_pending"})]);
        let flow = DeviceFlow { client_id: "cid".into(), transport: &pending };
        let dc = DeviceCode { device_code: "d".into(), user_code: "U".into(), verification_uri: "v".into(), expires_in: 900, interval: 5 };
        let e = flow.poll_once(&dc).unwrap_err();
        assert_eq!(e.code, "oauth_pending");
        let done = FakeForm(vec![json!({"access_token":"tok123"})]);
        let flow2 = DeviceFlow { client_id: "cid".into(), transport: &done };
        assert_eq!(flow2.poll_once(&dc).unwrap(), "tok123");
    }
    #[test]
    fn bridge_commands_disable_builtin_tools() {
        let (p, args) = bridge_command("claude", Path::new("/tmp/mcp.json"), "hi", "airlockd", Path::new("/w")).unwrap();
        assert_eq!(p, "claude");
        let joined = args.join(" ");
        assert!(joined.contains("--disallowedTools") && joined.contains("mcp__airlock__exec"));
        let (_p2, a2) = bridge_command("codex", Path::new("/tmp/m.json"), "hi", "airlockd", Path::new("/w")).unwrap();
        assert!(a2.join(" ").contains("mcp_servers.airlock"));
        assert!(bridge_command("nope", Path::new("/tmp/m.json"), "x", "h", Path::new("/w")).is_err());
    }

    #[test]
    fn run_bridge_executes_program() {
        let out = run_bridge("echo", &["bridge-hi".into()]).unwrap();
        assert!(out.contains("bridge-hi"));
    }
}
