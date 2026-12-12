//! 3-axis routing: tier x effort x speed.
//!
//! The orchestrator emits an abstract [`Route`]; each provider adapter
//! translates only the fields its capability matrix supports (see
//! `ir::ProviderCapabilities`). Effort is dialled per turn, but only when the
//! active model confirms cache-safe switching — otherwise the base effort
//! stays pinned so the KV-cache prefix never churns.

use crate::ir::{Effort, Speed};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier { Heavy, Workhorse, Bulk }

impl Tier {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "heavy" | "hard" => Some(Self::Heavy),
            "workhorse" | "daily" | "default" => Some(Self::Workhorse),
            "bulk" | "cheap" | "subagent" => Some(Self::Bulk),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self { Self::Heavy => "heavy", Self::Workhorse => "workhorse", Self::Bulk => "bulk" }
    }
}

/// Ground-truth signal from the last exec turn, used to dial the next turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnSignal { Normal, MechanicalRead, CrashRecovery }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route { pub tier: Tier, pub effort: Effort, pub speed: Speed }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingPolicy {
    pub tier: Tier,
    pub speed: Speed,
    pub base_effort: Effort,
    /// Only true when the model's capability matrix confirms that changing
    /// effort between turns preserves the static prompt cache.
    pub cache_safe_effort_switch: bool,
    /// Self-managed context pruning (frontier/minimal only); guided profiles
    /// keep automatic harness compaction.
    pub self_manage_context: bool,
}

impl Default for RoutingPolicy {
    fn default() -> Self { Self::new(Tier::Workhorse, Speed::Standard, Effort::Medium, false, false) }
}

impl RoutingPolicy {
    pub fn new(tier: Tier, speed: Speed, base_effort: Effort, cache_safe: bool, self_manage: bool) -> Self {
        Self { tier, speed, base_effort, cache_safe_effort_switch: cache_safe, self_manage_context: self_manage }
    }

    /// Derive routing from the resolved model profile. Frontier `minimal`
    /// profiles get the heavy tier + self-managed context; guided profiles
    /// get the workhorse tier + automatic compaction. Callers may still
    /// override the tier/speed explicitly.
    pub fn for_profile(prompt_profile: crate::profiles::PromptProfile, effort: Effort,
                       cache_safe: bool, tier: Option<Tier>, speed: Speed) -> Self {
        let frontier = prompt_profile == crate::profiles::PromptProfile::Minimal;
        // Choosing the shorter prompt must not silently buy more reasoning.
        // Only an explicit tier can raise or cap the model's configured effort.
        let base = Self::initial_effort(effort, tier);
        let tier = tier.unwrap_or(if frontier { Tier::Heavy } else { Tier::Workhorse });
        Self::new(tier, speed, base, cache_safe, frontier)
    }

    pub fn initial_effort(effort: Effort, tier: Option<Tier>) -> Effort {
        match tier {
            Some(Tier::Heavy) => effort.max(Effort::High),
            Some(Tier::Bulk) => effort.min(Effort::Medium),
            Some(Tier::Workhorse) | None => effort,
        }
    }

    /// Dial effort from a turn signal. Mechanical reads drop to low; crash
    /// recovery raises to at least high. Both no-op when the model cannot
    /// switch effort cache-safely.
    pub fn decide(&self, signal: TurnSignal) -> Route {
        let effort = if !self.cache_safe_effort_switch {
            self.base_effort
        } else {
            match signal {
                TurnSignal::Normal => self.base_effort,
                TurnSignal::MechanicalRead => self.base_effort.min(Effort::Low),
                TurnSignal::CrashRecovery => self.base_effort.max(Effort::High),
            }
        };
        Route { tier: self.tier, effort, speed: self.speed }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::PromptProfile;

    #[test]
    fn tier_and_speed_parse() {
        assert_eq!(Tier::parse("heavy"), Some(Tier::Heavy));
        assert_eq!(Tier::parse("WORKHORSE"), Some(Tier::Workhorse));
        assert_eq!(Tier::parse("bulk"), Some(Tier::Bulk));
        assert_eq!(Tier::parse("nope"), None);
        assert_eq!(Speed::parse("ultrafast"), None);
        assert_eq!(Speed::parse("fast"), Some(Speed::Fast));
        assert_eq!(Speed::parse("standard"), Some(Speed::Standard));
    }

    #[test]
    fn effort_dials_only_when_cache_safe() {
        let p = RoutingPolicy::new(Tier::Heavy, Speed::Standard, Effort::Medium, true, true);
        assert_eq!(p.decide(TurnSignal::Normal).effort, Effort::Medium);
        assert_eq!(p.decide(TurnSignal::MechanicalRead).effort, Effort::Low);
        assert_eq!(p.decide(TurnSignal::CrashRecovery).effort, Effort::High);
        let pinned = RoutingPolicy::new(Tier::Heavy, Speed::Fast, Effort::High, false, true);
        assert_eq!(pinned.decide(TurnSignal::MechanicalRead).effort, Effort::High);
        assert_eq!(pinned.decide(TurnSignal::CrashRecovery).effort, Effort::High);
        assert_eq!(pinned.decide(TurnSignal::Normal).speed, Speed::Fast);
    }

    #[test]
    fn profile_drives_tier_and_context_mode() {
        let heavy = RoutingPolicy::for_profile(PromptProfile::Minimal, Effort::Medium, true, None, Speed::Standard);
        assert_eq!(heavy.tier, Tier::Heavy);
        assert!(heavy.self_manage_context);
        assert_eq!(heavy.base_effort, Effort::Medium);
        assert_eq!(RoutingPolicy::initial_effort(Effort::Low, Some(Tier::Heavy)), Effort::High);
        let guided = RoutingPolicy::for_profile(PromptProfile::Guided, Effort::Medium, true, None, Speed::Standard);
        assert_eq!(guided.tier, Tier::Workhorse);
        assert!(!guided.self_manage_context);
        let bulk = RoutingPolicy::for_profile(PromptProfile::Guided, Effort::High, true, Some(Tier::Bulk), Speed::Fast);
        assert_eq!(bulk.base_effort, Effort::Medium);
        assert_eq!(bulk.speed, Speed::Fast);
    }
}
