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
use std::process::Stdio;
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

const ANTHROPIC_BASE: &str = "https://api.anthropic.com/v1";

pub fn catalogue() -> Vec<ProviderInfo> {
    vec![
        ProviderInfo { id: "anthropic", kind: WireKind::Anthropic, default_base: ANTHROPIC_BASE, default_model: "claude-sonnet-5-5", fast_model: "claude-haiku-5-5", env_var: "ANTHROPIC_API_KEY" },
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

/// Parse provider[:model[:base-url]]. OpenRouter routes (:free, :tee, :nitro,
/// etc.) and Ollama tags (model:tag) are kept inside the model ID whenever
/// the URL starts with `:http://` or `:https://`.
pub fn split_spec(spec: &str) -> (&str, &str, Option<&str>) {
    let Some((id, rest)) = spec.split_once(':') else { return (spec, "", None); };
    for scheme in [":http://", ":https://"] {
        if let Some(pos) = rest.find(scheme) {
            return (id, &rest[..pos], Some(&rest[pos + 1..]));
        }
    }
    if id == "openrouter" {
        if let Some((_, tail)) = rest.split_once(':') {
            let (variant, base) = tail.split_once(':').map_or((tail, None), |(s, b)| (s, Some(b)));
            if matches!(variant, "free" | "tee" | "nitro" | "online" | "floor" | "exacto" | "thinking") {
                return (id, &rest[..rest.len() - tail.len() + variant.len()], base);
            }
        }
    }
    let Some((model, tail)) = rest.split_once(':') else { return (id, rest, None); };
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
        let (raw_base, query) = self.base.split_once('?').map_or((self.base.as_str(), None), |(b, q)| (b, Some(q)));
        let base = raw_base.trim_end_matches('/');
        let mut path = match self.kind {
            WireKind::Anthropic => format!("{base}/messages"),
            WireKind::OpenAiResponses => {
                if base.ends_with("/responses") { base.to_owned() } else { format!("{base}/responses") }
            }
            WireKind::OpenAiCompat => {
                if base.contains("/chat/completions") { base.to_owned() }
                else { format!("{base}/chat/completions") }
            }
            WireKind::Gemini => format!("{base}/models/{}:generateContent", self.model),
        };
        if let Some(q) = query {
            path.push('?');
            path.push_str(q);
        }
        path
    }
    pub fn headers(&self) -> Vec<(String, String)> {
        let has_key = !self.api_key.trim().is_empty();
        let mut out = vec![("content-type".into(), "application/json".into())];
        match self.kind {
            WireKind::Anthropic => {
                out.push(("anthropic-version".into(), "2023-06-01".into()));
                if has_key {
                    out.push(("x-api-key".into(), self.api_key.clone()));
                }
            }
            WireKind::Gemini => {
                if has_key {
                    out.push(("x-goog-api-key".into(), self.api_key.clone()));
                }
            }
            WireKind::OpenAiCompat | WireKind::OpenAiResponses => {
                if has_key {
                    out.push(("authorization".into(), format!("Bearer {}", self.api_key)));
                }
            }
        }
        out
    }
    pub fn is_local(&self) -> bool {
        crate::security::service_url(&self.base).is_ok_and(|(_, local)| local)
    }
    pub fn fast(&self) -> Endpoint {
        let mut e = self.clone();
        let default_base = provider_info(&e.provider).map(|i| i.default_base.trim_end_matches('/'));
        if Some(e.base.trim_end_matches('/')) != default_base {
            return e;
        }
        if e.provider == "openrouter" && e.model.contains(':') {
            return e;
        }
        if let Some(fm) = &self.fast_model {
            e.model = fm.clone();
            e.caps = capabilities_for(&e.provider, fm);
            e.kind = wire_for(&e.provider, e.kind, fm, &e.base);
        }
        e
    }
}

mod cache;
pub use cache::IdleCache;
mod http;
pub use http::{HttpTransport, ReqwestTransport, StreamRequest};

// An API or reverse proxy may echo credentials or request text in an error.
// Only fixed guidance reaches the terminal and the saved event log.
fn response_error(provider: &str, status: u16, body: &str) -> ToolError {
    let data = serde_json::from_str::<Value>(body).unwrap_or_default();
    let error = &data["error"];
    let reason = error["code"].as_str().or_else(|| error["type"].as_str());
    let guidance = match (status, reason) {
        (413, _) | (_, Some("context_length_exceeded")) => "Shorten the prompt or start a new session.",
        (401, _) | (_, Some("invalid_api_key")) => "Check the API key or run airlock login.",
        (402, _) | (_, Some("insufficient_quota")) => "Check the billing limits on your account.",
        (403, _) => "Check your account's access to this model.",
        (404, _) | (_, Some("model_not_found")) => "Check the model name and endpoint.",
        (429, _) => "Rate limit reached. Try again later.",
        (500.., _) => "The provider is having trouble. Try again later.",
        _ => "Check the model, effort and endpoint.",
    };
    let message = format!("{provider} HTTP {status}. {guidance}");
    if status == 429 || status >= 500 {
        ToolError::retry("provider_unavailable", message)
    } else {
        ToolError::new("provider_http", message)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Usage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_tokens: Option<u64>,
}

impl Usage {
    pub(crate) fn parse(kind: WireKind, response: &Value) -> Option<Self> {
        let data = &response["usage"];
        let (input, output, cached, written) = match kind {
            WireKind::OpenAiCompat => (
                data["prompt_tokens"].as_u64()?,
                data["completion_tokens"].as_u64()?,
                data["prompt_tokens_details"]["cached_tokens"].as_u64(),
                None,
            ),
            WireKind::OpenAiResponses => (
                data["input_tokens"].as_u64()?,
                data["output_tokens"].as_u64()?,
                data["input_tokens_details"]["cached_tokens"].as_u64(),
                None,
            ),
            WireKind::Anthropic => {
                let cached = data["cache_read_input_tokens"].as_u64();
                let written = data["cache_creation_input_tokens"].as_u64();
                (
                    data["input_tokens"].as_u64()?.saturating_add(cached.unwrap_or(0)).saturating_add(written.unwrap_or(0)),
                    data["output_tokens"].as_u64()?,
                    cached,
                    written,
                )
            }
            WireKind::Gemini => {
                let data = &response["usageMetadata"];
                let prompt = data["promptTokenCount"].as_u64()?;
                let cand = data["candidatesTokenCount"].as_u64();
                let thought = data["thoughtsTokenCount"].as_u64();
                if cand.is_none() && thought.is_none() && data["totalTokenCount"].as_u64().is_none() {
                    return None;
                }
                (
                    prompt,
                    cand.unwrap_or(0).saturating_add(thought.unwrap_or(0)),
                    data["cachedContentTokenCount"].as_u64(),
                    None,
                )
            }
        };
        let cached_tokens = cached.map(|n| n.min(input));
        let cache_write_tokens = written.map(|n| n.min(input.saturating_sub(cached_tokens.unwrap_or(0))));
        Some(Self { input_tokens: input, output_tokens: output, cached_tokens, cache_write_tokens })
    }
    pub fn cache_rate(&self) -> Option<f64> {
        self.cached_tokens.filter(|_| self.input_tokens > 0).map(|n| n as f64 / self.input_tokens as f64)
    }
    fn estimate_price(&self, profile: &ModelProfile) -> Option<f64> {
        let in_rate = profile.input_per_mtok?;
        let out_rate = profile.output_per_mtok?;
        let read_rate = profile.cache_read_per_mtok.unwrap_or(in_rate * 0.1);
        let write_rate = profile.cache_write_per_mtok.unwrap_or(in_rate * 1.25);
        let cached = self.cached_tokens.unwrap_or(0).min(self.input_tokens);
        let written = self.cache_write_tokens.unwrap_or(0).min(self.input_tokens.saturating_sub(cached));
        let uncached = self.input_tokens.saturating_sub(cached).saturating_sub(written);
        Some((uncached as f64 * in_rate + cached as f64 * read_rate + written as f64 * write_rate + self.output_tokens as f64 * out_rate) / 1_000_000.0)
    }
}

#[derive(Debug)]
pub struct Completion {
    pub message: Msg,
    pub usage: Option<Usage>,
    pub estimated_cost: Option<f64>,
    pub failover: Vec<FailoverHit>,
    pub truncated: bool,
    pub model: String,
    /// Native controls actually sent to the endpoint that answered.
    pub effort: Option<Effort>,
    pub speed: Speed,
}

/// Read only transport metadata, never the assistant's text or tool arguments.
pub(crate) fn reported_model(provider: &str, metadata: &Value) -> Option<String> {
    ["model", "modelVersion", "model_id"].into_iter()
        .filter_map(|key| metadata[key].as_str())
        .find(|id| *id != "default" && crate::catalog::safe_id(provider, id))
        .map(|id| crate::security::redact(id).into_owned())
}

// Read the compiled request after capability checks and model-specific
// clamping. A token budget or an omitted field is not a named effort.
fn sent_effort(kind: WireKind, body: &Value) -> Option<Effort> {
    let level = match kind {
        WireKind::Anthropic => &body["output_config"]["effort"],
        WireKind::OpenAiCompat => &body["reasoning_effort"],
        WireKind::OpenAiResponses => &body["reasoning"]["effort"],
        WireKind::Gemini => &body["generationConfig"]["thinkingConfig"]["thinkingLevel"],
    };
    Effort::parse(level.as_str()?)
}

#[derive(Debug, Clone, Serialize)]
pub struct FailoverHit { pub from: usize, pub to: usize, pub status: u16, pub provider: String }

/// Per-request controls. Routed fields apply only to the primary endpoint.
/// Failover retains the user's original pin, speed and local model profiles.
#[derive(Debug, Clone, Default)]
pub struct CompleteOpts {
    pub effort_override: Option<Effort>,
    pub thinking_override: Option<ThinkingMode>,
    /// Independent speed axis (None = profile default / standard).
    pub speed: Option<Speed>,
    pub deadline: Option<Instant>,
    pub routed_effort: Option<Effort>,
    pub routed_speed: Option<Speed>,
    pub managed_context: bool,
    pub max_output_tokens: Option<u32>,
    pub cancel: crate::CancellationToken,
}

pub struct ProviderChain {
    pub endpoints: Vec<Endpoint>,
    subscription: Option<crate::bridge::Subscription>,
    subscription_effort: Option<Effort>,
    idle_cache: Option<std::sync::Arc<IdleCache>>,
    transport: std::sync::Arc<dyn HttpTransport>,
    cooldown_until: Mutex<HashMap<usize, Instant>>,
    profiles: Profiles,
    retries: usize,
}

impl ProviderChain {
    pub fn new(endpoints: Vec<Endpoint>) -> Self {
        Self { retries: 2, ..Self::with_transport(endpoints, std::sync::Arc::new(ReqwestTransport::default())) }
    }
    pub fn with_transport(endpoints: Vec<Endpoint>, t: std::sync::Arc<dyn HttpTransport>) -> Self {
        for endpoint in &endpoints {
            if !endpoint.api_key.trim().is_empty() {
                crate::security::register_secret(&endpoint.api_key);
            }
        }
        Self { endpoints, subscription: None, subscription_effort: None, idle_cache: None, transport: t,
            cooldown_until: Mutex::new(HashMap::new()), profiles: Profiles::empty(), retries: 0 }
    }
    pub fn with_retries(mut self, retries: usize) -> Self { self.retries = retries; self }
    pub fn subscription(backend: crate::bridge::Subscription) -> Self {
        Self { subscription: Some(backend), retries: 0, ..Self::new(vec![]) }
    }
    pub(crate) fn subscription_vendor(&self) -> Option<crate::bridge::Vendor> {
        self.subscription.as_ref().map(|sub| sub.vendor)
    }
    /// A profile or tier supplies a default. An explicit effort pin is
    /// handled separately so the two have different approval semantics.
    pub fn with_subscription_effort(mut self, effort: Option<Effort>) -> Self {
        self.subscription_effort = effort;
        self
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
    // A fallback must be able to accept the same transcript as the primary.
    pub(crate) fn context_window(&self) -> usize {
        use crate::bridge::Vendor;
        let catalog = crate::catalog::Catalog::load();
        let window = |provider: &str, model: &str| {
            self.profile_for(model).context_window.unwrap_or_else(|| catalog.context_window(provider, model))
        };
        if let Some(sub) = &self.subscription {
            let provider = match sub.vendor {
                Vendor::Codex => "openai", Vendor::Claude => "anthropic", Vendor::Gemini => "gemini",
            };
            return window(provider, sub.model.as_deref().unwrap_or_default());
        }
        self.endpoints.iter().map(|ep| window(&ep.provider, &ep.model)).min()
            .unwrap_or(crate::context::DEFAULT_WINDOW)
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
            .with_retries(self.retries)
    }
    pub fn is_cooling(&self, idx: usize) -> bool {
        self.cooldown_until.lock().unwrap().get(&idx).map(|t| *t > Instant::now()).unwrap_or(false)
    }
    fn cool(&self, idx: usize, secs: u64) {
        self.cooldown_until.lock().unwrap().insert(idx, Instant::now() + Duration::from_secs(secs));
    }

    pub fn complete(&self, msgs: &[Msg], signatures: &[String], opts: CompleteOpts) -> TResult<Completion> {
        self.complete_observed(msgs, signatures, opts, None, 0)
    }

    pub(crate) fn complete_observed(&self, msgs: &[Msg], signatures: &[String], opts: CompleteOpts, observer: Option<&StreamObserver<'_>>, estimated_tokens: usize) -> TResult<Completion> {
        if opts.cancel.is_cancelled() { return Err(ToolError::cancelled()); }
        if let Some(sub) = &self.subscription {
            if let Some(observer) = observer { observer(None); }
            if opts.cancel.is_cancelled() { return Err(ToolError::cancelled()); }
            let effort_override = opts.routed_effort.or(opts.effort_override).or(self.subscription_effort);
            return sub.complete(msgs, signatures, CompleteOpts { effort_override, ..opts });
        }
        let mut hits = Vec::new();
        let mut last_err: Option<ToolError> = None;
        for (idx, ep) in self.endpoints.iter().enumerate() {
            if opts.cancel.is_cancelled() { return Err(ToolError::cancelled()); }
            let mut timeout = Duration::from_secs(600);
            if let Some(deadline) = opts.deadline {
                timeout = timeout.min(deadline.saturating_duration_since(Instant::now()));
                if timeout.is_zero() { return Err(ToolError::new("deadline", "prompt deadline reached")); }
            }
            if self.is_cooling(idx) { continue; }
            let prof = self.profiles.resolve(&ep.model);
            let (effort, speed) = if idx == 0 {
                (opts.routed_effort.or(opts.effort_override), opts.routed_speed.or(opts.speed))
            } else {
                (opts.effort_override, opts.speed)
            };
            let thinking_mode = opts.thinking_override.unwrap_or(prof.thinking_mode);
            let caps = ep.caps;
            let wire = CompileOpts {
                model: ep.model.clone(), effort: effort.unwrap_or(prof.default_effort), thinking_mode,
                tool_signatures: signatures.to_vec(), max_tokens: opts.max_output_tokens.unwrap_or(8192), caps,
                speed: speed.unwrap_or_default(),
            };
            let attempts = if self.retries > 0 && !ep.is_local() && self.endpoints.len() == 1 {
                1 + self.retries
            } else {
                1
            };
            for attempt in 0..attempts {
                if opts.cancel.is_cancelled() { return Err(ToolError::cancelled()); }
                let mut timeout = Duration::from_secs(600);
                if let Some(deadline) = opts.deadline {
                    timeout = timeout.min(deadline.saturating_duration_since(Instant::now()));
                    if timeout.is_zero() { return Err(ToolError::new("deadline", "prompt deadline reached")); }
                }
                let mut body = compile(ep.kind, msgs, &wire);
                if let Some(observer) = observer { observer(None); }
                if opts.cancel.is_cancelled() { return Err(ToolError::cancelled()); }
                let emit = |text: &str| { if let Some(observer) = observer { observer(Some(text)); } };
                let stream = observer.map(|_| (ep.kind, &emit as &dyn Fn(&str)));
                let cache = self.idle_cache.as_ref().and_then(|idle| {
                    idle.prepare(self, &mut body, estimated_tokens).map(|sent| (idle, sent))
                });
                let result = self.transport.post_turn(&ep.url(), &body, &ep.headers(), timeout, stream, &opts.cancel);
                if opts.cancel.is_cancelled() { return Err(ToolError::cancelled()); }
                match result {
                    Ok((status, parsed, raw)) => {
                        if (200..300).contains(&status) {
                            match parse_response(ep.kind, &parsed) {
                                Some(message) if message.has_actionable_content() => {
                                    let truncated = crate::ir::is_truncated(ep.kind, &parsed);
                                    let usage = Usage::parse(ep.kind, &parsed);
                                    let estimated_cost = usage.as_ref().and_then(|u| u.estimate_price(&prof));
                                    let effort = sent_effort(ep.kind, &body);
                                    let speed = if body["service_tier"] == "priority" { Speed::Fast } else { Speed::Standard };
                                    if let Some((idle, sent)) = cache {
                                        idle.remember(sent, self, body, &parsed, &message);
                                    }
                                    let model = reported_model(&ep.provider, &parsed).unwrap_or_else(|| ep.model.clone());
                                    return Ok(Completion { message, usage, estimated_cost, failover: hits, truncated, model, effort, speed });
                                }
                                _ => {
                                    last_err = Some(ToolError::retry("provider_parse", format!("empty or invalid response from {}", ep.provider)));
                                    if attempt + 1 < attempts {
                                        sleep_cancellable(Duration::from_millis(1000u64 << attempt), opts.deadline, &opts.cancel)?;
                                        continue;
                                    }
                                    if idx + 1 < self.endpoints.len() {
                                        hits.push(FailoverHit { from: idx, to: idx + 1, status, provider: ep.provider.clone() });
                                    }
                                }
                            }
                        } else {
                            // An explicit fallback chain still advances immediately.
                            // A single endpoint can retry at its own reset, even
                            // when it is sooner than the usual cooldown.
                            if status == 429 && self.endpoints.len() == 1 {
                                if let Some(limit) = crate::usage_limit::http_limit(&parsed) {
                                    return Err(limit.error());
                                }
                            }
                            let error = response_error(&ep.provider, status, &raw);
                            if !error.retryable { return Err(error); }
                            let billing_429 = status == 429 && parsed["error"]["code"].as_str().is_some_and(|c| matches!(c, "insufficient_quota" | "credits_required" | "billing_error" | "insufficient_credits"));
                            if !billing_429 && attempt + 1 < attempts {
                                sleep_cancellable(Duration::from_millis(1000u64 << attempt), opts.deadline, &opts.cancel)?;
                                continue;
                            }
                            self.cool(idx, if status == 429 { 30 } else { 10 });
                            last_err = Some(error);
                            if idx + 1 < self.endpoints.len() {
                                hits.push(FailoverHit { from: idx, to: idx + 1, status, provider: ep.provider.clone() });
                            }
                        }
                    }
                    Err(e) => {
                        if opts.deadline.is_some_and(|d| Instant::now() >= d) {
                            return Err(ToolError::new("deadline", "provider request reached the prompt deadline"));
                        }
                        if !e.retryable { return Err(e); }
                        last_err = Some(e);
                        if attempt + 1 < attempts {
                            sleep_cancellable(Duration::from_millis(1000u64 << attempt), opts.deadline, &opts.cancel)?;
                            continue;
                        }
                        self.cool(idx, 10);
                        if idx + 1 < self.endpoints.len() {
                            hits.push(FailoverHit { from: idx, to: idx + 1, status: 0, provider: ep.provider.clone() });
                        }
                    }
                }
                break;
            }
        }
        Err(last_err.unwrap_or_else(|| ToolError::retry("provider_chain", "all endpoints exhausted (cooldown)")))
    }
}

fn sleep_cancellable(duration: Duration, deadline: Option<Instant>, cancel: &crate::CancellationToken) -> TResult<()> {
    let target = Instant::now() + duration;
    let target = deadline.map_or(target, |d| target.min(d));
    loop {
        if cancel.is_cancelled() {
            return Err(ToolError::cancelled());
        }
        let now = Instant::now();
        if now >= target {
            if deadline.is_some_and(|d| now >= d) {
                return Err(ToolError::new("deadline", "provider request reached the prompt deadline"));
            }
            return Ok(());
        }
        std::thread::sleep(target.saturating_duration_since(now).min(Duration::from_millis(50)));
    }
}

// ---------------- Vault: OS Keychain (secret-tool) with AES-256-GCM fallback ----------------

pub struct Vault { dir: PathBuf }

impl Vault {
    pub fn new(dir: PathBuf) -> Self { Self { dir } }
    pub fn dir(&self) -> &std::path::Path { &self.dir }
    /// True only when this vault points at the user's real config directory
    /// (not a unit test or a temporary test directory).
    pub fn uses_host_state(&self) -> bool {
        !cfg!(test)
            && self.dir == Self::default_dir()
            && !self.dir.starts_with(std::env::temp_dir())
    }
    fn use_keychain(&self) -> bool {
        cfg!(target_os = "linux") && self.uses_host_state()
    }
    pub fn default_dir() -> PathBuf {
        if let Some(config) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(config).join("airlock");
        }
        #[cfg(windows)]
        if let Some(config) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(config).join("airlock");
        }
        crate::fallback_home_dir().join(".config").join("airlock")
    }
    fn valid_keychain_name(name: &str) -> bool {
        !name.is_empty() && !name.starts_with('-') && !name.bytes().any(|b| b == 0)
    }
    fn kc_store(&self, name: &str, secret: &str) -> bool {
        if !Self::valid_keychain_name(name) {
            return false;
        }
        let mut c = match crate::security::child_command("secret-tool")
            .args(["store", "--label", "airlock", "service", "airlock", "account", name])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => return false,
        };
        let written = c
            .stdin
            .take()
            .is_some_and(|mut pipe| pipe.write_all(secret.as_bytes()).is_ok());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match c.try_wait() {
                Ok(Some(status)) => return written && status.success(),
                Ok(None) if std::time::Instant::now() >= deadline => {
                    let _ = c.kill();
                    let _ = c.wait();
                    return false;
                }
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(10)),
                Err(_) => {
                    let _ = c.kill();
                    let _ = c.wait();
                    return false;
                }
            }
        }
    }
    fn kc_get(&self, name: &str) -> Option<String> {
        if !Self::valid_keychain_name(name) {
            return None;
        }
        let mut cmd = crate::security::child_command("secret-tool");
        cmd.args(["lookup", "service", "airlock", "account", name])
            .stdin(Stdio::null());
        let out = crate::process::run_raw(
            cmd,
            std::time::Duration::from_secs(5),
            64 * 1024,
            &Default::default(),
        )
        .ok()?;
        if !out.timed_out && out.code == 0 {
            Some(
                String::from_utf8_lossy(&out.stdout)
                    .trim_end_matches(['\n', '\r'])
                    .to_string(),
            )
        } else {
            None
        }
    }
    fn kc_delete(&self, name: &str) -> bool {
        if !Self::valid_keychain_name(name) {
            return false;
        }
        let mut cmd = crate::security::child_command("secret-tool");
        cmd.args(["clear", "service", "airlock", "account", name])
            .stdin(Stdio::null());
        crate::process::run_raw(
            cmd,
            std::time::Duration::from_secs(5),
            64 * 1024,
            &Default::default(),
        )
        .is_ok_and(|out| !out.timed_out && out.code == 0)
    }
    fn master_key(&self, create: bool) -> TResult<[u8; 32]> {
        let path = self.dir.join("master.key");
        match std::fs::read(&path) {
            Ok(bytes) => bytes.try_into().map_err(|_| ToolError::new("vault", format!("{} has an invalid key length", path.display()))),
            Err(e) if create && e.kind() == std::io::ErrorKind::NotFound => {
                let mut key = [0; 32];
                getrandom::fill(&mut key).map_err(|e| ToolError::new("vault", format!("random key: {e}")))?;
                crate::kv::atomic_write_private(&path, &key).map_err(vault_io)?;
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
        crate::kv::atomic_write_private(&self.enc_file(), &bytes).map_err(vault_io)
    }
    fn lock_vault(&self) -> TResult<std::fs::File> {
        crate::kv::ensure_private_dir(&self.dir).map_err(vault_io)?;
        let lock = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false)
            .open(self.dir.join("vault.lock")).map_err(vault_io)?;
        lock.lock().map_err(vault_io)?;
        Ok(lock)
    }
    fn enc_put(&self, name: &str, secret: &str) -> TResult<()> {
        use aes_gcm::{aead::{Aead, KeyInit, Payload}, Aes256Gcm};
        let _lock = self.lock_vault()?;
        let mut m = self.load_enc()?;
        let key = self.master_key(m.is_empty())?;
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| ToolError::new("vault", format!("key init: {e}")))?;
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).map_err(|e| ToolError::new("vault", format!("random nonce: {e}")))?;
        let nonce_arr = aes_gcm::Nonce::try_from(&nonce[..]).map_err(|e| ToolError::new("vault", format!("nonce: {e}")))?;
        let ct = cipher.encrypt(&nonce_arr, Payload { msg: secret.as_bytes(), aad: name.as_bytes() })
            .map_err(|e| ToolError::new("vault", format!("encrypt: {e}")))?;
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let mut blob = nonce.to_vec(); blob.extend_from_slice(&ct);
        m.insert(name.into(), B64.encode(blob));
        self.save_enc(&m)
    }
    fn enc_get(&self, name: &str) -> TResult<Option<String>> {
        use aes_gcm::{aead::{Aead, KeyInit, Payload}, Aes256Gcm};
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let entries = self.load_enc()?;
        let Some(entry) = entries.get(name) else { return Ok(None); };
        let invalid = || ToolError::new("vault", format!("could not decrypt credential for {name}"));
        let blob = B64.decode(entry).map_err(|_| invalid())?;
        let (nonce, ciphertext) = blob.split_at_checked(12).ok_or_else(invalid)?;
        let key = self.master_key(false)?;
        let cipher = Aes256Gcm::new((&key).into());
        let nonce = aes_gcm::Nonce::try_from(nonce).map_err(|_| invalid())?;
        let plaintext = cipher
            .decrypt(&nonce, Payload { msg: ciphertext, aad: name.as_bytes() })
            .or_else(|_| cipher.decrypt(&nonce, ciphertext))
            .map_err(|_| invalid())?;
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
        crate::kv::atomic_write_private(&self.dir.join("active-provider"), id.as_bytes()).map_err(vault_io)
    }

    pub fn active_provider(&self) -> TResult<Option<String>> {
        let mut id = String::new();
        match std::fs::File::open(self.dir.join("active-provider")) {
            Ok(file) => file.take(128).read_to_string(&mut id).map_err(vault_io)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(vault_io(e)),
        };
        let id = id.trim().to_owned();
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
        if self.use_keychain() && self.kc_store(name, secret) {
            let _lock = self.lock_vault()?;
            let mut entries = self.load_enc()?;
            if entries.remove(name).is_some() {
                self.save_enc(&entries)?;
            }
            return Ok("os-keychain");
        }
        self.enc_put(name, secret)?;
        if self.use_keychain() {
            let _ = self.kc_delete(name);
        }
        Ok("aes-256-gcm-file")
    }
    pub fn get(&self, name: &str) -> TResult<Option<String>> {
        if self.use_keychain() {
            if let Some(secret) = self.kc_get(name) { return Ok(Some(secret)); }
        }
        self.enc_get(name)
    }
    pub fn delete(&self, name: &str) -> TResult<()> {
        let _lock = self.lock_vault()?;
        let mut entries = self.load_enc()?;
        if entries.remove(name).is_some() { self.save_enc(&entries)?; }
        if self.use_keychain() && self.kc_get(name).is_some() && !self.kc_delete(name) {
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
            (429, json!({"error":{"type":"rate_limit_error"},"retry_after":"1"})),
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
    fn primary_route_does_not_leak_to_the_answering_fallback() {
        let mock = std::sync::Arc::new(SeqMock { calls: Mutex::new(vec![]), plan: vec![
            (429, json!({"error":{"type":"rate_limit_error"}})),
            (200, json!({"model":"gpt-6-resolved","output":[
                {"type":"message","content":[{"type":"output_text","text":"ok"}]}
            ]})),
        ]});
        let endpoints = ["primary", "fallback"].map(|name| Endpoint {
            kind: WireKind::OpenAiResponses, caps: ProviderCapabilities::openai_responses(),
            ..ep("openai", &format!("https://{name}/v1"), "gpt-6")
        });
        let chain = ProviderChain::with_transport(endpoints.into(), mock);
        let reply = chain.complete(&[Msg::user("work")], &[], CompleteOpts {
            effort_override: Some(Effort::Low), routed_effort: Some(Effort::High),
            routed_speed: Some(Speed::Fast), ..Default::default()
        }).unwrap();
        assert_eq!(reply.model, "gpt-6-resolved");
        assert_eq!(reply.effort, Some(Effort::Low));
        assert_eq!(reply.speed, Speed::Standard);
        assert_eq!(reply.failover.len(), 1);
    }
    #[test]
    fn single_provider_can_retry_after_a_short_reset() {
        let mock = std::sync::Arc::new(SeqMock { calls: Mutex::new(vec![]), plan: vec![
            (429, json!({"error":{"type":"rate_limit_error","message":"private"},"retry_after":"1"})),
            (200, json!({"choices":[{"message":{"content":"ok"}}]})),
        ]});
        let chain = ProviderChain::with_transport(vec![ep("openai", "https://a/v1", "m")], mock);
        let error = chain.complete(&[], &[], Default::default()).unwrap_err();
        assert!(!error.to_value().to_string().contains("private"));
        assert!(crate::usage_limit::UsageLimit::from_error(&error).unwrap().reset_at.is_some());
        assert!(!chain.is_cooling(0));
        assert_eq!(chain.complete(&[], &[], Default::default()).unwrap().message.text_only(), "ok");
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
        let fixture = tempfile::tempdir().unwrap();
        let dir = fixture.path().to_owned();
        let v = Vault::new(dir.clone());
        // force file backend path regardless of host keychain presence by direct enc methods
        v.enc_put("test", "s3cret").unwrap();
        assert_eq!(v.enc_get("test").unwrap().as_deref(), Some("s3cret"));
        // ciphertext on disk must not contain plaintext
        let raw = std::fs::read_to_string(v.enc_file()).unwrap();
        assert!(!raw.contains("s3cret"));
        // AAD binds entry to provider name: swapping ciphertext across keys must fail
        let mut map: HashMap<String, String> = serde_json::from_str(&raw).unwrap();
        let swapped = map.get("test").unwrap().clone();
        map.insert("other".into(), swapped);
        std::fs::write(v.enc_file(), serde_json::to_vec(&map).unwrap()).unwrap();
        assert!(v.enc_get("other").is_err());

        // Legacy entries written without AAD still decrypt cleanly
        {
            use aes_gcm::{aead::{Aead, KeyInit}, Aes256Gcm};
            use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
            let key = v.master_key(false).unwrap();
            let cipher = Aes256Gcm::new((&key).into());
            let nonce = [7u8; 12];
            let ct = cipher.encrypt((&nonce).into(), b"legacy-key".as_slice()).unwrap();
            let mut blob = nonce.to_vec();
            blob.extend_from_slice(&ct);
            map.insert("legacy".into(), B64.encode(blob));
            std::fs::write(v.enc_file(), serde_json::to_vec(&map).unwrap()).unwrap();
            assert_eq!(v.enc_get("legacy").unwrap().as_deref(), Some("legacy-key"));
        }

        // Trailing newline in active-provider is tolerated cleanly
        std::fs::write(dir.join("active-provider"), "openai\n").unwrap();
        assert_eq!(v.active_provider().unwrap().as_deref(), Some("openai"));
    }

    #[test]
    fn split_spec_url_headers_fast_usage_and_retries() {
        assert_eq!(
            split_spec("openai:qwen2.5-coder:32b:http://localhost:11434/v1"),
            ("openai", "qwen2.5-coder:32b", Some("http://localhost:11434/v1"))
        );
        assert_eq!(split_spec("openrouter:vendor/model:nitro"), ("openrouter", "vendor/model:nitro", None));
        let mut azure = ep("openai", "https://my.openai.azure.com/openai/deployments/d?api-version=2025-01", "gpt-5");
        assert_eq!(
            azure.url(),
            "https://my.openai.azure.com/openai/deployments/d/chat/completions?api-version=2025-01"
        );
        assert_eq!(azure.fast().model, "gpt-5", "custom base must keep configured model");
        azure.api_key.clear();
        assert!(!azure.headers().iter().any(|(k, _)| k == "authorization"));
        let or_free = ep("openrouter", "https://openrouter.ai/api/v1", "vendor/m:free");
        assert_eq!(or_free.fast().model, "vendor/m:free");

        let gem = Usage::parse(
            WireKind::Gemini,
            &json!({"usageMetadata": {"promptTokenCount": 100, "thoughtsTokenCount": 40, "cachedContentTokenCount": 60}}),
        )
        .unwrap();
        assert_eq!((gem.input_tokens, gem.output_tokens, gem.cached_tokens), (100, 40, Some(60)));
        let anth = Usage::parse(
            WireKind::Anthropic,
            &json!({"usage": {"input_tokens": 100, "output_tokens": 50, "cache_read_input_tokens": 200, "cache_creation_input_tokens": 100}}),
        )
        .unwrap();
        let prof = crate::profiles::parse_config("[models.m]\ninput_per_mtok=3.0\noutput_per_mtok=15.0\n")
            .unwrap()
            .resolve("m");
        let cost = anth.estimate_price(&prof).unwrap();
        assert!((cost - (100.0 * 3.0 + 200.0 * 0.3 + 100.0 * 3.75 + 50.0 * 15.0) / 1e6).abs() < 1e-12);

        let mock = std::sync::Arc::new(SeqMock {
            calls: Mutex::new(vec![]),
            plan: vec![(503, json!({})), (200, json!({"choices": [{"message": {"content": "recovered"}}]}))],
        });
        let chain = ProviderChain::with_transport(vec![ep("openai", "https://api.openai.com/v1", "m")], mock.clone()).with_retries(1);
        let reply = chain.complete(&[Msg::user("hi")], &[], Default::default()).unwrap();
        assert_eq!(reply.message.text_only(), "recovered");
        assert_eq!(mock.calls.lock().unwrap().len(), 2);
    }

    #[test]
    fn vault_in_tempdir_never_uses_os_keychain() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::new(dir.path().to_path_buf());
        assert!(!vault.uses_host_state());
        assert!(!vault.use_keychain());
        let backend = vault.store("anthropic", "test-only-key").unwrap();
        assert_eq!(backend, "aes-256-gcm-file");
        assert_eq!(vault.get("anthropic").unwrap().as_deref(), Some("test-only-key"));
        vault.delete("anthropic").unwrap();
        assert_eq!(vault.get("anthropic").unwrap(), None);
    }
}
