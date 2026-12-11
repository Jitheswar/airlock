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
pub mod context;
pub mod handoff;
pub mod policy;
pub mod routing;
pub mod sandbox;
pub mod schema;
pub mod security;
pub mod session;
pub mod steering;
pub mod tools;
pub mod trust;
pub mod update;
#[cfg(unix)]
pub mod daemon;

pub use error::{ToolError, TResult};

use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use tools::Approver;

/// Abortable single-line read for interactive prompts: on a TTY it reads
/// raw bytes itself so Ctrl-C aborts the prompt (returns None) instead of
/// echoing as ^C into a cooked line (or killing the process via SIGINT).
/// Non-TTY falls back to a plain cooked read.
fn read_line_abortable() -> Option<String> {
    #[cfg(unix)]
    use std::io::IsTerminal as _;
    #[cfg(unix)]
    if std::io::stdin().is_terminal() {
        if let Some(r) = read_line_raw_abortable() { return r; }
    }
    let mut line = String::new();
    match std::io::stdin().read_line(&mut line) {
        Ok(_) => Some(line.trim().to_string()),
        Err(_) => Some(String::new()),
    }
}

#[cfg(unix)]
fn read_line_raw_abortable() -> Option<Option<String>> {
    use std::io::Read as _;
    struct Restore(String);
    impl Drop for Restore {
        fn drop(&mut self) {
            if let Ok(tty) = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty") {
                let _ = std::process::Command::new("stty").arg(&self.0).stdin(tty).status();
            }
        }
    }
    let mut tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").ok()?;
    let out = std::process::Command::new("stty").arg("-g").stdin(tty.try_clone().ok()?).output().ok()?;
    if !out.status.success() { return None; }
    let _restore = Restore(String::from_utf8_lossy(&out.stdout).trim().to_string());
    let st = std::process::Command::new("stty")
        .args(["-icanon", "-echo", "-isig", "min", "0", "time", "1"]).stdin(tty.try_clone().ok()?).status().ok()?;
    if !st.success() { return None; }
    let mut buf: Vec<char> = Vec::new();
    let read_byte = |tty: &mut std::fs::File| -> Option<u8> {
        loop {
            let mut b = [0u8; 1];
            match tty.read(&mut b) {
                Ok(0) => std::thread::sleep(std::time::Duration::from_millis(10)),
                Ok(_) => return Some(b[0]),
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        }
    };
    loop {
        let b = read_byte(&mut tty)?;
        match b {
            0x03 => return Some(None), // Ctrl-C: abort (deny)
            0x04 => { if buf.is_empty() { return Some(None); } }
            b'\r' | b'\n' => {
                eprint!("\r\n");
                return Some(Some(buf.iter().collect::<String>().trim().to_string()));
            }
            0x7f | 0x08 => {
                if buf.pop().is_some() { eprint!("\u{8} \u{8}"); let _ = std::io::stderr().flush(); }
            }
            0x15 => { buf.clear(); eprint!("\r\u{1b}[K"); let _ = std::io::stderr().flush(); }
            0x1b => {
                // consume an escape sequence best-effort (arrows etc.)
                let mut b2 = [0u8; 1];
                if tty.read(&mut b2).unwrap_or(0) == 1 && b2[0] == b'[' {
                    for _ in 0..6 {
                        let mut c = [0u8; 1];
                        match tty.read(&mut c) {
                            Ok(1) if (0x40..=0x7e).contains(&c[0]) => break,
                            Ok(_) => {}
                            Err(_) => break,
                        }
                    }
                }
            }
            _ if b >= 0x20 => {
                let need = if b >= 0xf0 { 3 } else if b >= 0xe0 { 2 } else if b >= 0xc0 { 1 } else { 0 };
                let mut bytes = vec![b];
                for _ in 0..need {
                    let mut c = [0u8; 1];
                    if tty.read(&mut c).unwrap_or(0) == 1 { bytes.push(c[0]); }
                }
                if let Some(ch) = std::str::from_utf8(&bytes).ok().and_then(|s| s.chars().next()) {
                    buf.push(ch);
                    eprint!("{ch}");
                    let _ = std::io::stderr().flush();
                }
            }
            _ => {}
        }
    }
}

/// Interactive terminal approver: prints to stderr, reads y/yes from stdin.
/// EOF, Ctrl-C, or anything else = deny (fail-closed).
pub fn cli_approver() -> Approver {
    Arc::new(|req: &tools::HitlRequest| {
        eprintln!("\n[HITL] {} — {}\n  args: {}\n  approve? [y/N]", req.tool, req.reason, req.args_summary);
        let _ = std::io::stderr().flush();
        match read_line_abortable() {
            Some(line) => matches!(line.trim().to_lowercase().as_str(), "y" | "yes"),
            None => false,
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
            provider: id.into(), kind: info.kind, base, model: model.clone(),
            fast_model: Some(info.fast_model.into()), api_key,
            caps: provider::capabilities_for(id, &model),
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
