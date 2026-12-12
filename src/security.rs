//! Execution boundaries. Full access is an explicit operator choice.
//!
//! `host` (default): full QuickJS isolation, CaMeL provenance tainting,
//! an isolated offline shell, and HITL gates — for running on the user's own OS.
//! `external`: an ephemeral container/VM is the real boundary, so internal
//! HITL prompts and command allowlists are relaxed for frontier speed, while
//! git snapshots, crash ledgers, and the resource meter stay intact.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::Command;

pub(crate) const LOCALHOST: [SocketAddr; 2] = [
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
];

pub(crate) fn loopback_ip(url: &reqwest::Url) -> bool {
    url.host_str()
        .and_then(|host| host.trim_matches(['[', ']']).parse::<IpAddr>().ok())
        .is_some_and(|ip| ip.is_loopback())
}

/// Only a direct connection to the local machine may carry a prompt over HTTP.
/// Callers pin localhost to LOCALHOST and disable proxies for these requests.
pub(crate) fn service_url(text: &str) -> crate::TResult<(reqwest::Url, bool)> {
    use crate::ToolError;
    let url = reqwest::Url::parse(text)
        .map_err(|_| ToolError::new("endpoint", "Invalid service URL."))?;
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(ToolError::new("endpoint", "Remove credentials and fragments from the service URL."));
    }
    let local = url.host_str() == Some("localhost") || loopback_ip(&url);
    if url.scheme() != "https" && !(local && url.scheme() == "http") {
        return Err(ToolError::new("endpoint", "Use HTTPS for remote services. HTTP is limited to localhost and loopback IP addresses."));
    }
    Ok((url, local))
}

/// Helpers inherit the user's normal environment, minus provider credentials.
/// This prevents accidental disclosure in child output. Commands still run as
/// the user, and callers can explicitly supply credentials to an MCP server.
pub fn child_command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut command = Command::new(program);
    for provider in crate::provider::catalogue() {
        command.env_remove(provider.env_var);
    }
    for key in [
        "AIRLOCK_API_KEY",
        "CODEX_API_KEY",
        "CODEX_ACCESS_TOKEN",
        "ANTHROPIC_AUTH_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "GOOGLE_API_KEY",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "ANTIGRAVITY_API_KEY",
        "AGY_API_KEY",
    ] {
        command.env_remove(key);
    }
    command
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Boundary {
    #[default]
    Host,
    External,
    FullAccess,
}

impl Boundary {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "host" => Some(Self::Host),
            "external" | "container" | "vm" => Some(Self::External),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str { match self { Self::Host => "host", Self::External => "external", Self::FullAccess => "full" } }
    pub fn child_args(self) -> &'static [&'static str] {
        match self {
            Self::FullAccess => &["--full-access"],
            Self::Host => &["--boundary", "host"],
            Self::External => &["--boundary", "external"],
        }
    }
    pub fn hitl_enabled(&self) -> bool { *self == Self::Host }
    pub fn network_jail(&self) -> bool { *self == Self::Host }
    /// Host mode escalates obviously destructive shell commands to HITL even
    /// when the session is not tainted. External mode trusts the container.
    pub fn command_needs_hitl(&self, cmd: &str) -> bool {
        *self == Self::Host && destructive_command(cmd)
    }
}

/// Conservative host-mode denylist. This is a backstop, not a sandbox: the
/// real security boundary is the broker's path confinement / secret blocking
/// and the user's approval gate.
pub fn destructive_command(cmd: &str) -> bool {
    let c = cmd.to_ascii_lowercase();
    let tokens: Vec<&str> = c.split_whitespace().collect();
    let has = |needle: &str| tokens.iter().any(|t| t.contains(needle));
    (has("rm") && (has("-rf") || has("--force") || has("-fr")))
        || has("mkfs") || has("dd") && has("of=/dev/")
        || has("shutdown") || has("reboot") || has("curl") && has("| sh")
        || c.contains("> /dev/") && !c.contains("/dev/null")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boundary_defaults_and_parses() {
        assert_eq!(Boundary::default(), Boundary::Host);
        assert_eq!(Boundary::parse("external"), Some(Boundary::External));
        assert_eq!(Boundary::parse("host"), Some(Boundary::Host));
        assert_eq!(Boundary::parse("???"), None);
        assert!(Boundary::Host.hitl_enabled() && Boundary::Host.network_jail());
        assert!(!Boundary::External.hitl_enabled() && !Boundary::External.network_jail());
    }

    #[test]
    fn destructive_gate_only_in_host_mode() {
        assert!(destructive_command("rm -rf /tmp/thing"));
        assert!(destructive_command("mkfs.ext4 /dev/sda"));
        assert!(!destructive_command("cargo test"));
        assert!(Boundary::Host.command_needs_hitl("rm -rf build"));
        assert!(!Boundary::External.command_needs_hitl("rm -rf build"));
    }
}
