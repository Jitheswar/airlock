//! Model backends for the canonical message IR. Subscription CLIs return the
//! same Completion as HTTP endpoints so all tools go through the same Runner.
//!
//! Failover: the IR is recompiled per request, so a 429/5xx cooldown simply
//! moves to the next endpoint in the chain with no history translation loss.

use crate::error::{ToolError, TResult};
use crate::ir::{compile, parse_response, CompileOpts, Effort, Msg, Speed, ThinkingMode, WireKind};
use serde::Serialize;
use serde_json::Value;
#[cfg(test)]
use serde_json::json;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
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
        ProviderInfo { id: "anthropic", kind: WireKind::Anthropic, default_base: "https://api.anthropic.com/v1", default_model: "claude-sonnet-5-5", fast_model: "claude-haiku-5-5", env_var: "ANTHROPIC_API_KEY" },
        ProviderInfo { id: "openai", kind: WireKind::OpenAiCompat, default_base: "https://api.openai.com/v1", default_model: "gpt-6.1-terra", fast_model: "gpt-6-luna", env_var: "OPENAI_API_KEY" },
        ProviderInfo { id: "grok", kind: WireKind::OpenAiCompat, default_base: "https://api.x.ai/v1", default_model: "grok-4.7", fast_model: "grok-4.3", env_var: "XAI_API_KEY" },
        ProviderInfo { id: "glm", kind: WireKind::OpenAiCompat, default_base: "https://api.z.ai/api/paas/v4", default_model: "glm-5.4", fast_model: "glm-5.3-flash", env_var: "GLM_API_KEY" },
        ProviderInfo { id: "minimax", kind: WireKind::OpenAiCompat, default_base: "https://api.minimax.io/v1", default_model: "MiniMax-M4", fast_model: "MiniMax-M3.1-Flash", env_var: "MINIMAX_API_KEY" },
        ProviderInfo { id: "openrouter", kind: WireKind::OpenAiCompat, default_base: "https://openrouter.ai/api/v1", default_model: "anthropic/claude-sonnet-5.5", fast_model: "openai/gpt-6-luna", env_var: "OPENROUTER_API_KEY" },
        ProviderInfo { id: "gemini", kind: WireKind::Gemini, default_base: "https://generativelanguage.googleapis.com/v1beta", default_model: "gemini-4-hydrogen", fast_model: "gemini-3.5-flash-lite", env_var: "GEMINI_API_KEY" },
        ProviderInfo { id: "copilot", kind: WireKind::OpenAiCompat, default_base: "https://api.githubcopilot.com", default_model: "claude-sonnet-5.5", fast_model: "claude-haiku-5.5", env_var: "COPILOT_TOKEN" },
    ]
}
pub fn provider_info(id: &str) -> Option<ProviderInfo> { catalogue().into_iter().find(|p| p.id == id) }

/// Parse provider[:model[:base-url]]. OpenRouter's :free and :tee routes
/// are part of the model ID. Keep all colons in the endpoint intact.
pub fn split_spec(spec: &str) -> (&str, &str, Option<&str>) {
    let Some((id, rest)) = spec.split_once(':') else { return (spec, "", None); };
    let Some((model, tail)) = rest.split_once(':') else { return (id, rest, None); };
    if id == "openrouter" {
        let (variant, base) = tail.split_once(':').map_or((tail, None), |(s, b)| (s, Some(b)));
        if matches!(variant, "free" | "tee") {
            return (id, &rest[..model.len() + 1 + variant.len()], base);
        }
    }
    (id, model, Some(tail))
}

pub use crate::ir::ProviderCapabilities;

/// Declarative capability matrix resolved per (provider, model) in the
/// registry. No hardcoded wire hacks live in the adapters: they only read
/// these flags. Model-name checks here are about *declaring* what a model
/// supports, not about shaping JSON in the compiler.
pub fn capabilities_for(provider: &str, model: &str) -> ProviderCapabilities {
    let m = model.to_ascii_lowercase();
    match provider {
        "anthropic" => {
            let frontier = !crate::effort::levels(provider, &m).is_empty();
            if frontier { ProviderCapabilities::claude_frontier() } else { ProviderCapabilities::none() }
        }
        "openai" => {
            if m.contains("gpt-6") || m.contains("codex") { ProviderCapabilities::openai_responses() }
            else if m.starts_with("gpt-5") || m.starts_with("o1") || m.starts_with("o3") || m.starts_with("o4") {
                ProviderCapabilities::openai_chat()
            } else { ProviderCapabilities::strict_compat() }
        }
        "gemini" => ProviderCapabilities::gemini(),
        // Grok, GLM, MiniMax, OpenRouter, Copilot: strict compatible
        // endpoints that reject reasoning/speed fields with HTTP 400.
        _ => ProviderCapabilities::strict_compat(),
    }
}

pub fn wire_for(provider: &str, default: WireKind, model: &str, base: &str) -> WireKind {
    if provider == "openai" {
        if base.trim_end_matches('/').ends_with("/responses") || model.contains("codex") || model.starts_with("gpt-6") {
            WireKind::OpenAiResponses
        } else {
            WireKind::OpenAiCompat
        }
    } else {
        default
    }
}

type StreamObserver<'a> = dyn Fn(Option<&str>) + 'a;

#[derive(Clone)]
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

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint").field("provider", &self.provider)
            .field("model", &self.model).field("kind", &self.kind).finish_non_exhaustive()
    }
}

impl Endpoint {
    pub fn url(&self) -> String {
        match self.kind {
            WireKind::Anthropic => format!("{}/messages", self.base.trim_end_matches('/')),
            WireKind::OpenAiResponses => {
                let base = self.base.trim_end_matches('/');
                if base.ends_with("/responses") { base.to_owned() } else { format!("{base}/responses") }
            }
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
            WireKind::OpenAiCompat | WireKind::OpenAiResponses => vec![
                ("authorization".into(), format!("Bearer {}", self.api_key)),
                ("content-type".into(), "application/json".into()),
            ],
        }
    }
    pub fn fast(&self) -> Endpoint {
        let mut e = self.clone();
        if let Some(fm) = &self.fast_model {
            e.model = fm.clone();
            e.caps = capabilities_for(&e.provider, fm);
            e.kind = wire_for(&e.provider, e.kind, fm, &e.base);
        }
        e
    }
}

pub trait HttpTransport: Send + Sync {
    fn post_json(&self, url: &str, body: &Value, headers: &[(String, String)]) -> TResult<(u16, Value, String)>;

    fn post_json_with_timeout(&self, url: &str, body: &Value, headers: &[(String, String)], _: Duration) -> TResult<(u16, Value, String)> {
        self.post_json(url, body, headers)
    }
    fn post_stream(&self, request: StreamRequest<'_>) -> TResult<(u16, Value, String)> {
        self.post_json_with_timeout(request.url, request.body, request.headers, request.timeout)
    }

}

pub struct StreamRequest<'a> {
    pub url: &'a str,
    pub kind: WireKind,
    pub body: &'a Value,
    pub headers: &'a [(String, String)],
    pub timeout: Duration,
    pub on_text: &'a dyn Fn(&str),
}

#[derive(Default)]
pub struct ReqwestTransport {
    client: OnceLock<TResult<reqwest::blocking::Client>>,
}

const MAX_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;

fn response_too_large() -> ToolError {
    ToolError::new("provider_size", "provider response exceeded 16 MiB")
}

fn read_json(status: u16, body: impl Read) -> TResult<(u16, Value, String)> {
    let success = (200..300).contains(&status);
    let limit = if success { MAX_RESPONSE_BYTES + 1 } else { 4096 };
    let mut bytes = Vec::new();
    body.take(limit).read_to_end(&mut bytes)
        .map_err(|_| ToolError::retry("provider_http", "failed to read provider response"))?;
    if !success {
        return Ok((status, Value::Null, String::from_utf8_lossy(&bytes).into_owned()));
    }
    if bytes.len() as u64 > MAX_RESPONSE_BYTES { return Err(response_too_large()); }
    let text = String::from_utf8(bytes).map_err(|_| ToolError::retry("provider_http", "invalid UTF-8 response"))?;
    let parsed = serde_json::from_str(&text).unwrap_or(Value::Null);
    Ok((status, parsed, text))
}

impl ReqwestTransport {
    fn send(&self, url: &str, body: &Value, headers: &[(String, String)], timeout: Duration)
        -> TResult<reqwest::blocking::Response>
    {
        let error = |e: reqwest::Error| ToolError::retry("provider_http", e.without_url().to_string());
        // Custom key headers and prompt bodies must stay on the configured endpoint.
        let client = self.client.get_or_init(|| reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none()).build().map_err(error))
            .as_ref().map_err(Clone::clone)?;
        let mut req = client.post(url).timeout(timeout);
        for (k, v) in headers { req = req.header(k.as_str(), v.as_str()); }
        let response = req.json(body).send().map_err(error)?;
        if response.status().is_redirection() {
            return Err(ToolError::new("provider_redirect", "configure the final provider URL directly"));
        }
        Ok(response)
    }
}

impl HttpTransport for ReqwestTransport {
    fn post_json(&self, url: &str, body: &Value, headers: &[(String, String)]) -> TResult<(u16, Value, String)> {
        self.post_json_with_timeout(url, body, headers, Duration::from_secs(600))
    }
    fn post_json_with_timeout(&self, url: &str, body: &Value, headers: &[(String, String)], timeout: Duration) -> TResult<(u16, Value, String)> {
        let response = self.send(url, body, headers, timeout)?;
        let status = response.status().as_u16();
        read_json(status, response)
    }

    fn post_stream(&self, request: StreamRequest<'_>) -> TResult<(u16, Value, String)> {
        let mut body = request.body.clone();
        let url = if request.kind == WireKind::Gemini {
            request.url.replace(":generateContent", ":streamGenerateContent?alt=sse")
        } else {
            body["stream"] = true.into();
            request.url.to_owned()
        };
        let response = self.send(&url, &body, request.headers, request.timeout)?;
        let status = response.status().as_u16();
        if response.status().is_success()
            && response.headers().get(reqwest::header::CONTENT_TYPE).and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("text/event-stream"))
        {
            let mut reader = std::io::BufReader::new(response).take(MAX_RESPONSE_BYTES + 1);
            let parsed = crate::provider_stream::read(&mut reader, request.kind, request.on_text);
            if reader.limit() == 0 { return Err(response_too_large()); }
            return parsed.map(|parsed| (status, parsed, String::new()));
        }
        read_json(status, response)
    }

}

#[derive(Debug, Clone, Serialize)]
pub struct Usage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_tokens: Option<u64>,
}

impl Usage {
    pub(crate) fn parse(kind: WireKind, response: &Value) -> Option<Self> {
        let data = &response["usage"];
        let (input, output, cached) = match kind {
            WireKind::OpenAiCompat => (data["prompt_tokens"].as_u64()?, data["completion_tokens"].as_u64()?, data["prompt_tokens_details"]["cached_tokens"].as_u64()),
            WireKind::OpenAiResponses => (data["input_tokens"].as_u64()?, data["output_tokens"].as_u64()?, data["input_tokens_details"]["cached_tokens"].as_u64()),
            WireKind::Anthropic => {
                let cached = data["cache_read_input_tokens"].as_u64();
                let written = data["cache_creation_input_tokens"].as_u64().unwrap_or(0);
                (data["input_tokens"].as_u64()?.saturating_add(cached.unwrap_or(0)).saturating_add(written), data["output_tokens"].as_u64()?, cached)
            }
            WireKind::Gemini => {
                let data = &response["usageMetadata"];
                (data["promptTokenCount"].as_u64()?, data["candidatesTokenCount"].as_u64()?.saturating_add(data["thoughtsTokenCount"].as_u64().unwrap_or(0)), data["cachedContentTokenCount"].as_u64())
            }
        };
        Some(Self { input_tokens: input, output_tokens: output, cached_tokens: cached.map(|n| n.min(input)) })
    }
    pub fn cache_rate(&self) -> Option<f64> {
        self.cached_tokens.filter(|_| self.input_tokens > 0).map(|n| n as f64 / self.input_tokens as f64)
    }
    fn estimate_price(&self, profile: &ModelProfile) -> Option<f64> {
        Some((self.input_tokens as f64 * profile.input_per_mtok? + self.output_tokens as f64 * profile.output_per_mtok?) / 1_000_000.0)
    }
}

#[derive(Debug)]
pub struct Completion {
    pub message: Msg,
    pub usage: Option<Usage>,
    pub estimated_cost: Option<f64>,
    pub failover: Vec<FailoverHit>,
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
    pub deadline: Option<Instant>,
    pub routed_effort: Option<Effort>,

}

pub struct ProviderChain {
    pub endpoints: Vec<Endpoint>,
    subscription: Option<crate::bridge::Subscription>,
    transport: std::sync::Arc<dyn HttpTransport>,
    cooldown_until: Mutex<HashMap<usize, Instant>>,
    profiles: Profiles,
}

impl ProviderChain {
    pub fn new(endpoints: Vec<Endpoint>) -> Self {
        Self { endpoints, subscription: None, transport: std::sync::Arc::new(ReqwestTransport::default()), cooldown_until: Mutex::new(HashMap::new()), profiles: Profiles::empty() }
    }
    pub fn with_transport(endpoints: Vec<Endpoint>, t: std::sync::Arc<dyn HttpTransport>) -> Self {
        Self { endpoints, subscription: None, transport: t, cooldown_until: Mutex::new(HashMap::new()), profiles: Profiles::empty() }
    }
    pub fn subscription(backend: crate::bridge::Subscription) -> Self {
        Self { subscription: Some(backend), ..Self::new(vec![]) }
    }
    pub fn with_profiles(mut self, profiles: Profiles) -> Self { self.profiles = profiles; self }
    pub fn profiles(&self) -> &Profiles { &self.profiles }
    /// Effective profile for one endpoint's model (config > tier default).
    pub fn profile_for(&self, model: &str) -> ModelProfile { self.profiles.resolve(model) }
    /// Profile of the chain's primary endpoint — drives prompt selection.
    pub fn primary_profile(&self) -> ModelProfile {
        if let Some(sub) = &self.subscription {
            return self.profile_for(sub.model.as_deref().unwrap_or_default());
        }
        match self.endpoints.first() {
            Some(ep) => self.profile_for(&ep.model),
            None => ModelProfile::tier_default(""),
        }
    }
    /// Capability matrix of the primary endpoint — drives safe routing dials.
    pub fn primary_caps(&self) -> ProviderCapabilities {
        if self.subscription.is_some() { return ProviderCapabilities::none(); }
        self.endpoints.first().map(|e| e.caps).unwrap_or_else(ProviderCapabilities::claude_frontier)
    }
    pub fn fast_chain(&self) -> ProviderChain {
        if let Some(sub) = &self.subscription {
            return Self::subscription(sub.clone()).with_profiles(self.profiles.clone());
        }
        ProviderChain::with_transport(self.endpoints.iter().map(|e| e.fast()).collect(), self.transport.clone())
            .with_profiles(self.profiles.clone())
    }
    pub fn is_cooling(&self, idx: usize) -> bool {
        self.cooldown_until.lock().unwrap().get(&idx).map(|t| *t > Instant::now()).unwrap_or(false)
    }
    fn cool(&self, idx: usize, secs: u64) {
        self.cooldown_until.lock().unwrap().insert(idx, Instant::now() + Duration::from_secs(secs));
    }

    pub fn complete(&self, msgs: &[Msg], signatures: &[String], opts: CompleteOpts) -> TResult<Completion> {
        self.complete_observed(msgs, signatures, opts, None)
    }

    pub(crate) fn complete_observed(&self, msgs: &[Msg], signatures: &[String], opts: CompleteOpts, observer: Option<&StreamObserver<'_>>) -> TResult<Completion> {
        if let Some(sub) = &self.subscription {
            if let Some(observer) = observer { observer(None); }
            return sub.complete(msgs, signatures, opts);
        }
        let mut hits = Vec::new();
        let mut last_err: Option<ToolError> = None;
        for (idx, ep) in self.endpoints.iter().enumerate() {
            let mut timeout = Duration::from_secs(600);
            if let Some(deadline) = opts.deadline {
                timeout = timeout.min(deadline.saturating_duration_since(Instant::now()));
                if timeout.is_zero() { return Err(ToolError::new("deadline", "prompt deadline reached")); }
            }
            if self.is_cooling(idx) { continue; }
            let prof = self.profiles.resolve(&ep.model);
            let effort = opts.effort_override.or_else(|| (idx == 0).then_some(opts.routed_effort).flatten()).unwrap_or(prof.default_effort);
            let thinking_mode = opts.thinking_override.unwrap_or(prof.thinking_mode);
            let caps = ep.caps;
            let wire = CompileOpts {
                model: ep.model.clone(), effort, thinking_mode,
                tool_signatures: signatures.to_vec(), max_tokens: 8192, caps,
                speed: opts.speed.unwrap_or_default(),
            };
            let body = compile(ep.kind, msgs, &wire);
            let result = if let Some(observer) = observer {
                observer(None);
                self.transport.post_stream(StreamRequest {
                    url: &ep.url(), kind: ep.kind, body: &body, headers: &ep.headers(), timeout,
                    on_text: &|text| observer(Some(text)),
                })
            } else {
                self.transport.post_json_with_timeout(&ep.url(), &body, &ep.headers(), timeout)
            };
            match result {
                Ok((status, parsed, raw)) => {
                    if (200..300).contains(&status) {
                        match parse_response(ep.kind, &parsed) {
                            Some(message) if !message.content.is_empty() => {
                                let usage = Usage::parse(ep.kind, &parsed);
                                let estimated_cost = usage.as_ref().and_then(|u| u.estimate_price(&prof));
                                return Ok(Completion { message, usage, estimated_cost, failover: hits });
                            }
                            _ => {
                                last_err = Some(ToolError::retry("provider_parse", format!("empty or invalid response from {}", ep.provider)));
                                if idx + 1 < self.endpoints.len() {
                                    hits.push(FailoverHit { from: idx, to: idx + 1, status, provider: ep.provider.clone() });
                                }
                            }
                        }
                    } else if status == 429 || status >= 500 {
                        self.cool(idx, if status == 429 { 30 } else { 10 });
                        last_err = Some(ToolError::retry("provider_unavailable", format!("{} HTTP {status}: {}", ep.provider, crate::tools::truncate(&raw, 300))));
                        if idx + 1 < self.endpoints.len() {
                            hits.push(FailoverHit { from: idx, to: idx + 1, status, provider: ep.provider.clone() });
                        }
                        continue;
                    } else {
                        return Err(ToolError::new("provider_http", format!("{} HTTP {status}: {}", ep.provider, crate::tools::truncate(&raw, 500))));
                    }
                }
                Err(e) => {
                    if opts.deadline.is_some_and(|d| Instant::now() >= d) {
                        return Err(ToolError::new("deadline", "provider request reached the prompt deadline"));
                    }
                    if !e.retryable { return Err(e); }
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

pub struct Vault { dir: PathBuf }

impl Vault {
    pub fn new(dir: PathBuf) -> Self { Self { dir } }
    pub fn default_dir() -> PathBuf {
        if let Some(config) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(config).join("airlock");
        }
        #[cfg(windows)]
        if let Some(config) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(config).join("airlock");
        }
        std::env::home_dir().unwrap_or_else(std::env::temp_dir).join(".config").join("airlock")
    }
    fn kc_store(&self, name: &str, secret: &str) -> bool {
        let mut c = match Command::new("secret-tool").args(["store", "--label", "airlock", "service", "airlock", "account", name])
            .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() { Ok(c) => c, Err(_) => return false };
        let written = c.stdin.take().is_some_and(|mut pipe| pipe.write_all(secret.as_bytes()).is_ok());
        let status = c.wait();
        written && status.is_ok_and(|s| s.success())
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
    fn master_key(&self, create: bool) -> TResult<[u8; 32]> {
        let path = self.dir.join("master.key");
        match std::fs::read(&path) {
            Ok(bytes) => bytes.try_into().map_err(|_| ToolError::new("vault", format!("{} has an invalid key length", path.display()))),
            Err(e) if create && e.kind() == std::io::ErrorKind::NotFound => {
                let mut key = [0; 32];
                getrandom::fill(&mut key).map_err(|e| ToolError::new("vault", format!("random key: {e}")))?;
                crate::kv::atomic_write(&path, &key).map_err(vault_io)?;
                Ok(key)
            }
            Err(e) => Err(ToolError::new("vault", format!("read {}: {e}", path.display()))),
        }
    }
    fn enc_file(&self) -> PathBuf { self.dir.join("secrets.enc") }
    fn load_enc(&self) -> TResult<HashMap<String, String>> {
        let path = self.enc_file();
        match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| {
                ToolError::new("vault", format!("invalid vault {}: {e}", path.display()))
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HashMap::new()),
            Err(e) => Err(ToolError::new("vault", format!("read {}: {e}", path.display()))),
        }
    }
    fn save_enc(&self, m: &HashMap<String, String>) -> TResult<()> {
        let bytes = serde_json::to_vec(m).map_err(|e| ToolError::new("vault", e.to_string()))?;
        crate::kv::atomic_write(&self.enc_file(), &bytes).map_err(vault_io)
    }
    fn lock_vault(&self) -> TResult<std::fs::File> {
        std::fs::create_dir_all(&self.dir).map_err(vault_io)?;
        let lock = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false)
            .open(self.dir.join("vault.lock")).map_err(vault_io)?;
        lock.lock().map_err(vault_io)?;
        Ok(lock)
    }
    fn enc_put(&self, name: &str, secret: &str) -> TResult<()> {
        use aes_gcm::{aead::{Aead, KeyInit}, Aes256Gcm};
        let _lock = self.lock_vault()?;
        let mut m = self.load_enc()?;
        let key = self.master_key(m.is_empty())?;
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| ToolError::new("vault", format!("key init: {e}")))?;
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).map_err(|e| ToolError::new("vault", format!("random nonce: {e}")))?;
        let nonce_arr = aes_gcm::Nonce::try_from(&nonce[..]).map_err(|e| ToolError::new("vault", format!("nonce: {e}")))?;
        let ct = cipher.encrypt(&nonce_arr, secret.as_bytes())
            .map_err(|e| ToolError::new("vault", format!("encrypt: {e}")))?;
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let mut blob = nonce.to_vec(); blob.extend_from_slice(&ct);
        m.insert(name.into(), B64.encode(blob));
        self.save_enc(&m)
    }
    fn enc_get(&self, name: &str) -> TResult<Option<String>> {
        use aes_gcm::{aead::{Aead, KeyInit}, Aes256Gcm};
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let entries = self.load_enc()?;
        let Some(entry) = entries.get(name) else { return Ok(None); };
        let invalid = || ToolError::new("vault", format!("could not decrypt credential for {name}"));
        let blob = B64.decode(entry).map_err(|_| invalid())?;
        let (nonce, ciphertext) = blob.split_at_checked(12).ok_or_else(invalid)?;
        let key = self.master_key(false)?;
        let cipher = Aes256Gcm::new((&key).into());
        let nonce = aes_gcm::Nonce::try_from(nonce).map_err(|_| invalid())?;
        let plaintext = cipher.decrypt(&nonce, ciphertext).map_err(|_| invalid())?;
        String::from_utf8(plaintext).map(Some).map_err(|_| invalid())
    }
    // Persist only a catalogue identifier. A config file must never be able to
    // redirect an API key to a different endpoint or choose executable paths.
    fn login_target(id: &str) -> TResult<()> {
        if provider_info(id).is_some() || id.strip_prefix("sub:").and_then(crate::bridge::Vendor::from_id).is_some() {
            return Ok(());
        }
        Err(ToolError::new("auth", "Invalid active provider. Choose one with airlock login."))
    }

    pub fn select_provider(&self, id: &str) -> TResult<()> {
        Self::login_target(id)?;
        crate::kv::atomic_write(&self.dir.join("active-provider"), id.as_bytes()).map_err(vault_io)
    }

    pub fn active_provider(&self) -> TResult<Option<String>> {
        let mut id = String::new();
        match std::fs::File::open(self.dir.join("active-provider")) {
            Ok(file) => file.take(128).read_to_string(&mut id).map_err(vault_io)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(vault_io(e)),
        };
        Self::login_target(&id)?;
        Ok(Some(id))
    }

    pub fn forget_provider(&self, id: &str) -> TResult<()> {
        if self.active_provider()?.as_deref() == Some(id) {
            std::fs::remove_file(self.dir.join("active-provider")).map_err(vault_io)?;
        }
        Ok(())
    }
    pub fn store(&self, name: &str, secret: &str) -> TResult<&'static str> {
        if cfg!(target_os = "linux") && self.kc_store(name, secret) { return Ok("os-keychain"); }
        self.enc_put(name, secret)?;
        Ok("aes-256-gcm-file")
    }
    pub fn get(&self, name: &str) -> TResult<Option<String>> {
        if cfg!(target_os = "linux") {
            if let Some(secret) = self.kc_get(name) { return Ok(Some(secret)); }
        }
        self.enc_get(name)
    }
    pub fn delete(&self, name: &str) -> TResult<()> {
        let _lock = self.lock_vault()?;
        let mut entries = self.load_enc()?;
        if entries.remove(name).is_some() { self.save_enc(&entries)?; }
        if cfg!(target_os = "linux") && self.kc_get(name).is_some() && !self.kc_delete(name) {
            return Err(ToolError::new("vault", format!("could not remove {name} from the OS keychain")));
        }
        Ok(())
    }
    pub fn has(&self, name: &str) -> bool { self.get(name).is_ok_and(|secret| secret.is_some()) }
}

fn vault_io(e: std::io::Error) -> ToolError {
    ToolError::new("vault", e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn openrouter_routes_and_custom_endpoints_are_distinct() {
        assert_eq!(split_spec("openrouter:vendor/model:free"), ("openrouter", "vendor/model:free", None));
        assert_eq!(split_spec("openrouter:vendor/model:tee:http://localhost:1234/v1"),
            ("openrouter", "vendor/model:tee", Some("http://localhost:1234/v1")));
        assert_eq!(split_spec("openai::http://[::1]:1234/v1"), ("openai", "", Some("http://[::1]:1234/v1")));
    }

    #[test]
    fn active_provider_accepts_only_known_ids_and_never_endpoints() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::new(dir.path().to_path_buf());
        assert!(vault.active_provider().unwrap().is_none());
        vault.select_provider("sub:gemini").unwrap();
        vault.forget_provider("openai").unwrap();
        assert_eq!(vault.active_provider().unwrap().as_deref(), Some("sub:gemini"));
        vault.select_provider("openai").unwrap();
        assert!(vault.select_provider("openai:gpt-5:http://bad").is_err());
        vault.forget_provider("openai").unwrap();
        assert_eq!(vault.active_provider().unwrap(), None);
        std::fs::write(dir.path().join("active-provider"), "openai:gpt-5:http://bad").unwrap();
        assert!(vault.active_provider().is_err());
    }

    #[test]
    fn bound_json_responses_and_keep_only_an_error_preview() {
        let error = read_json(200, std::io::repeat(b' ')).unwrap_err();
        assert_eq!(error.code, "provider_size");
        let (status, _, raw) = read_json(503, std::io::repeat(b'x')).unwrap();
        assert_eq!((status, raw.len()), (503, 4096));
    }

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
        let completed = chain.complete(&msgs, &[], CompleteOpts { effort_override: Some(Effort::Low), ..Default::default() }).unwrap();
        let (m, hits) = (completed.message, completed.failover);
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
        assert_eq!(v.enc_get("test").unwrap().as_deref(), Some("s3cret"));
        // ciphertext on disk must not contain plaintext
        let raw = std::fs::read_to_string(v.enc_file()).unwrap();
        assert!(!raw.contains("s3cret"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
