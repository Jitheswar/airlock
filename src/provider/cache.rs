//! Opt-in caching for a large, direct Claude API conversation. A refresh
//! replays the exact cached prefix through the transport, never the runner.
use super::{Endpoint, HttpTransport, ProviderChain};
use crate::ir::{Block, Msg, WireKind};
use crate::steering::SteeringQueue;
use crate::CancellationToken;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

const MIN_TOKENS: u64 = 32_000;
const INTERVAL: Duration = Duration::from_secs(240);
const MAX_AGE: Duration = Duration::from_secs(270);
const TIMEOUT: Duration = Duration::from_secs(15);

pub struct IdleCache {
    hour: bool,
    cancel: CancellationToken,
    state: Mutex<State>,
    steering: SteeringQueue,
}

enum State {
    Empty,
    Ready(Box<Refresh>),
    Sending,
}

struct Refresh {
    sent: SystemTime,
    remaining: u8,
    cached: u64,
    body: Value,
    endpoint: Endpoint,
    transport: Arc<dyn HttpTransport>,
}

impl ProviderChain {
    pub fn with_idle_cache(mut self, cache: Option<Arc<IdleCache>>) -> Self {
        self.idle_cache = cache;
        self
    }
}

impl IdleCache {
    pub fn from_env(turn: &CancellationToken, steering: SteeringQueue) -> Option<Arc<Self>> {
        Self::new(&std::env::var("AIRLOCK_IDLE_CACHE").ok()?, turn, steering)
    }

    fn new(mode: &str, turn: &CancellationToken, steering: SteeringQueue) -> Option<Arc<Self>> {
        let hour = match mode {
            "on" => false,
            "1h" => true,
            _ => return None,
        };
        Some(Arc::new(Self {
            hour,
            steering,
            cancel: turn.child_token(),
            state: Mutex::new(State::Empty),
        }))
    }

    pub fn cancel(&self) {
        self.cancel.cancel();
        let mut state = self.state.lock().unwrap();
        if matches!(*state, State::Ready(_)) {
            *state = State::Empty;
        }
    }

    // Bound the foreground write too. New messages move the breakpoint
    // forward, so the next turn can reuse the preceding conversation.
    pub(super) fn prepare(
        &self,
        chain: &ProviderChain,
        body: &mut Value,
        estimated: usize,
    ) -> Option<SystemTime> {
        if estimated < MIN_TOKENS as usize || self.cancel.is_cancelled() {
            return None;
        }
        let [ep] = chain.endpoints.as_slice() else {
            return None;
        };
        if chain.subscription.is_some()
            || ep.kind != WireKind::Anthropic
            || ep.provider != "anthropic"
            || !ep.model.starts_with("claude-")
            || ep.base.trim_end_matches('/') != super::ANTHROPIC_BASE
        {
            return None;
        }
        let last = body["messages"].as_array_mut()?.last_mut()?;
        if last["role"] != "user" {
            return None;
        }
        let block = last["content"].as_array_mut()?.last_mut()?;
        match block["type"].as_str() {
            Some("text") if block["text"].as_str().is_some_and(|s| !s.is_empty()) => (),
            Some("tool_result" | "image") => (),
            _ => return None,
        }
        block["cache_control"] = json!({"type":"ephemeral"});
        if self.hour {
            block["cache_control"]["ttl"] = "1h".into();
            for system in body["system"].as_array_mut()? {
                system["cache_control"]["ttl"] = "1h".into();
            }
            return None;
        }
        Some(SystemTime::now())
    }

    pub(super) fn remember(
        &self,
        sent: SystemTime,
        chain: &ProviderChain,
        mut body: Value,
        reply: &Value,
        assistant: &Msg,
    ) {
        let usage = &reply["usage"];
        let count = |key: &str| usage[key].as_u64().unwrap_or(0);
        let cached =
            count("cache_read_input_tokens").saturating_add(count("cache_creation_input_tokens"));
        // A large uncached suffix would be re-billed on every refresh.
        if usage["input_tokens"].as_u64().is_none_or(|n| n > 1024)
            || cached < MIN_TOKENS
            || self.cancel.is_cancelled()
            || assistant
                .content
                .iter()
                .any(|b| matches!(b, Block::ToolCall { .. }))
            || body["stream"] == true
            || body["thinking"]["type"] == "enabled"
            || !body["output_config"]["format"].is_null()
            || matches!(body["tool_choice"]["type"].as_str(), Some("any" | "tool"))
        {
            return;
        }
        body["max_tokens"] = 0.into();
        *self.state.lock().unwrap() = State::Ready(Box::new(Refresh {
            sent,
            remaining: 2,
            cached,
            body,
            endpoint: chain.endpoints[0].clone(),
            transport: chain.transport.clone(),
        }));
    }

    /// Called on idle UI ticks only. False retires this prompt's cache.
    pub fn poll(self: &Arc<Self>) -> bool {
        self.poll_at(SystemTime::now())
    }

    fn poll_at(self: &Arc<Self>, now: SystemTime) -> bool {
        if self.cancel.is_cancelled() {
            return false;
        }
        let mut state = self.state.lock().unwrap();
        if let State::Ready(request) = &*state {
            // Wall time includes laptop suspend. Don't pay to rewrite an
            // expired prefix if the computer wakes up later.
            let Ok(age) = now.duration_since(request.sent) else {
                *state = State::Empty;
                return false;
            };
            if age < INTERVAL {
                return true;
            }
            if age >= MAX_AGE {
                *state = State::Empty;
                return false;
            }
        }
        if matches!(*state, State::Empty) {
            return false;
        }
        if self.steering.has_pending() {
            self.cancel.cancel();
            if matches!(*state, State::Ready(_)) {
                *state = State::Empty;
            }
            return false;
        }
        let State::Ready(mut request) = std::mem::replace(&mut *state, State::Sending) else {
            return true;
        };
        let cache = self.clone();
        std::thread::Builder::new()
            .name("airlock-cache".into())
            .spawn(move || {
                request.sent = now;
                request.remaining -= 1;
                let again = request.hit(&cache.cancel)
                    && request.remaining > 0
                    && !cache.cancel.is_cancelled();
                *cache.state.lock().unwrap() = if again {
                    State::Ready(request)
                } else {
                    State::Empty
                };
            })
            .is_ok()
    }
}

impl Refresh {
    fn hit(&self, cancel: &CancellationToken) -> bool {
        if cancel.is_cancelled() {
            return false;
        }
        let Ok((200, reply, _)) = self.transport.post_turn(
            &self.endpoint.url(),
            &self.body,
            &self.endpoint.headers(),
            TIMEOUT,
            None,
            cancel,
        ) else {
            return false;
        };
        let usage = &reply["usage"];
        usage["cache_read_input_tokens"]
            .as_u64()
            .is_some_and(|n| n >= self.cached)
            && usage["cache_creation_input_tokens"].as_u64().unwrap_or(0) == 0
            && usage["output_tokens"].as_u64() == Some(0)
    }
}

#[cfg(test)]
mod tests;
