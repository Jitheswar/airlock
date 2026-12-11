//! airlock — a minimal, production-grade Code-Mode AI agent harness.
//!
//! One model-facing tool (`exec(code)`), executed in a zero-authority
//! QuickJS sandbox; every capability is brokered on the host with schema
//! validation, CaMeL taint + HITL, disk-KV spill, restorable masking, git
//! snapshots, and provider-agnostic IR compilation with 429 failover.

pub mod error;
pub mod ir;
pub mod kv;
pub mod mcp;
pub mod profiles;
pub mod provider;
pub mod bench;
pub mod sandbox;
pub mod schema;
pub mod session;
pub mod tools;
pub mod update;
#[cfg(unix)]
pub mod daemon;

pub use error::{ToolError, TResult};

use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use tools::Approver;

/// Interactive terminal approver: prints to stderr, reads y/yes from stdin.
/// EOF or anything else = deny (fail-closed).
pub fn cli_approver() -> Approver {
    Arc::new(|req: &tools::HitlRequest| {
        eprintln!("\n[HITL] {} — {}\n  args: {}\n  approve? [y/N]", req.tool, req.reason, req.args_summary);
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        match std::io::stdin().read_line(&mut line) {
            Ok(0) => false,
            Ok(_) => matches!(line.trim().to_lowercase().as_str(), "y" | "yes"),
            Err(_) => false,
        }
    })
}

pub fn allow_approver() -> Approver { Arc::new(|_| true) }
pub fn deny_approver() -> Approver { Arc::new(|_| false) }

pub fn approver_from_policy(policy: &str) -> Approver {
    match policy {
        "allow" => allow_approver(),
        "deny" => deny_approver(),
        _ => cli_approver(),
    }
}

/// Build a provider chain from specs `provider[:model[:base]]...`.
/// API key resolution order: vault (`airlock login`) -> provider env var.
pub fn build_chain(specs: &[String], vault: &provider::Vault) -> TResult<provider::ProviderChain> {
    build_chain_with_profiles(specs, vault, profiles::Profiles::empty())
}

pub fn build_chain_with_profiles(specs: &[String], vault: &provider::Vault, profiles: profiles::Profiles) -> TResult<provider::ProviderChain> {
    let mut eps = Vec::new();
    for spec in specs {
        // provider[:model[:base]] — base URLs contain ':' so cap the split.
        let parts: Vec<&str> = spec.splitn(3, ':').collect();
        let id = parts[0];
        let info = provider::provider_info(id)
            .ok_or_else(|| ToolError::new("validation", format!("unknown provider {id:?}; see `airlock providers`")))?;
        let model = parts.get(1).filter(|s| !s.is_empty()).map(|s| s.to_string()).unwrap_or_else(|| info.default_model.into());
        let base = parts.get(2).filter(|s| !s.is_empty()).map(|s| s.to_string()).unwrap_or_else(|| info.default_base.into());
        let api_key = vault.get(id)
            .or_else(|| std::env::var(info.env_var).ok())
            .unwrap_or_default();
        eps.push(provider::Endpoint {
            provider: id.into(), kind: info.kind, base, model,
            fast_model: Some(info.fast_model.into()), api_key,
        });
    }
    if eps.iter().all(|e| e.api_key.is_empty()) {
        return Err(ToolError::new("auth",
            "no API key for any provider in chain — run `airlock login <provider>` or set the provider env var"));
    }
    Ok(provider::ProviderChain::new(eps).with_profiles(profiles))
}

pub fn default_socket_path() -> PathBuf {
    if let Ok(x) = std::env::var("XDG_RUNTIME_DIR") {
        if !x.is_empty() { return PathBuf::from(x).join("airlock.sock"); }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join(".local").join("share").join("airlock").join("airlockd.sock")
}

pub fn default_session_root(root: &std::path::Path) -> PathBuf { root.join(".airlock") }

#[cfg(test)]
mod tests {
    #[test]
    fn system_prompt_token_budget() {
        let t = crate::kv::est_tokens(crate::ir::SYSTEM_PROMPT);
        assert!(t <= 160, "~{t} tokens");
    }
}
