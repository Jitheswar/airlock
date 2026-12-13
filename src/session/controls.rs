//! Only the current top-level exec gets a handle to the next turn.
//! Requests are absolute, so repeating one cannot accumulate extra budget.
use super::{ModelProfile, RoutingPolicy, Runner, TurnClock};
use crate::ir::{Effort, Speed, ThinkingMode};
use crate::routing::Tier;
use crate::{TResult, ToolError};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub(crate) struct Ceilings {
    max_turns: usize,
    deadline_ms: u64,
    effort: Effort,
    pinned: bool,
    speed: Speed,
    efforts: Vec<Effort>,
    supports_speed: bool,
}

impl Ceilings {
    pub(super) fn new(runner: &Runner, routing: &RoutingPolicy, profile: &ModelProfile) -> Self {
        let caps = runner.chain.primary_caps();
        let mut efforts = if let Some(vendor) = runner.chain.subscription_vendor() {
            // Each subscription turn is a fresh CLI invocation. Only an
            // explicit request changes the vendor's normal effort flag.
            crate::effort::available(&format!("sub:{}", vendor.id()), &profile.model)
        } else if routing.cache_safe_effort_switch && caps.may_switch_effort() {
            runner.chain.endpoints.first().map_or_else(Vec::new, |ep| {
                crate::effort::available(&ep.provider, &ep.model)
            })
        } else {
            Vec::new()
        };
        efforts.retain(|&e| {
            profile.thinking_mode != ThinkingMode::Off
                && caps.safe_effort(profile.thinking_mode, e) == e
        });
        Self {
            max_turns: runner.max_turns,
            deadline_ms: runner.deadline_ms,
            effort: runner.ablation.effort.unwrap_or(routing.base_effort),
            pinned: runner.ablation.effort.is_some(),
            speed: routing.speed,
            efforts,
            supports_speed: caps.supports_speed,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Request {
    pub max_turns: Option<usize>,
    pub deadline_ms: Option<u64>,
    pub effort: Option<Effort>,
    pub speed: Option<Speed>,
    #[serde(default)]
    pub compact: bool,
}

pub(crate) struct Controls {
    pub ceilings: Arc<Ceilings>,
    pub clock: TurnClock,
    pub turn: usize,
    pub max_turns: usize,
    pub tier: Tier,
    pub pending: Mutex<Request>,
}

impl Controls {
    pub fn status(&self, paused: Duration) -> Value {
        let c = &self.ceilings;
        let meter = &self.clock.meter;
        let next = self.pending.lock().unwrap();
        json!({
            "turn": self.turn, "maxTurns": next.max_turns.unwrap_or(self.max_turns),
            "elapsedMs": self.clock.start.elapsed().saturating_sub(paused).as_millis(),
            "deadlineMs": next.deadline_ms.unwrap_or(self.clock.deadline_ms),
            "contextTokens": meter.ctx_tokens, "contextWindow": meter.ctx_limit,
            "cacheHitRate": meter.cache_hit_rate, "costUsd": meter.cost_usd,
            "model": meter.model, "tier": self.tier.as_str(), "effort": meter.effort.map(|e| e.as_str()),
            "speed": meter.speed, "nextEffort": next.effort.map(|e| e.as_str()),
            "nextSpeed": next.speed,
            "ceilings": { "maxTurns": c.max_turns, "deadlineMs": c.deadline_ms,
                "effort": c.effort.as_str(), "pinned": c.pinned, "speed": c.speed },
            "efforts": c.efforts.iter().map(Effort::as_str).collect::<Vec<_>>(),
            "supportsSpeed": c.supports_speed,
        })
    }

    /// Validate the whole request before asking once or changing anything.
    pub fn check(&self, args: &Value) -> TResult<(Request, Option<String>)> {
        let r =
            Request::deserialize(args).map_err(|e| ToolError::new("validation", e.to_string()))?;
        let c = &self.ceilings;
        if r.effort.is_some_and(|e| !c.efforts.contains(&e))
            || (r.speed.is_some() && !c.supports_speed)
        {
            return Err(ToolError::new(
                "unsupported_route",
                "This model cannot switch to that route. Check tools.harness.status({}).",
            ));
        }
        let mut limits = Vec::new();
        if let Some(n) = r.max_turns.filter(|&n| n > c.max_turns) {
            limits.push(format!("{n} turns (limit {})", c.max_turns));
        }
        if let Some(ms) = r
            .deadline_ms
            .filter(|&ms| c.deadline_ms != 0 && (ms == 0 || ms > c.deadline_ms))
        {
            limits.push(if ms == 0 {
                format!("disable the {} ms deadline", c.deadline_ms)
            } else {
                format!("extend the {} ms deadline to {ms} ms", c.deadline_ms)
            });
        }
        if let Some(e) = r
            .effort
            .filter(|&e| e > c.effort || (c.pinned && e != c.effort))
        {
            let constraint = if c.pinned { "pinned to" } else { "limit" };
            limits.push(format!(
                "{} effort ({constraint} {})",
                e.as_str(),
                c.effort.as_str()
            ));
        }
        if r.speed == Some(Speed::Fast) && c.speed != Speed::Fast {
            limits.push("fast speed (configured standard)".into());
        }
        let reason = (!limits.is_empty()).then(|| {
            format!(
                "For this prompt only — {}. Routing applies to one response.",
                limits.join(", ")
            )
        });
        Ok((r, reason))
    }

    pub fn queue(&self, change: Request) {
        let mut next = self.pending.lock().unwrap();
        next.max_turns = change.max_turns.or(next.max_turns);
        next.deadline_ms = change.deadline_ms.or(next.deadline_ms);
        next.effort = change.effort.or(next.effort);
        next.speed = change.speed.or(next.speed);
    }
}
