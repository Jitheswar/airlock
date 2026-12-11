//! Explicit decision boundaries in three buckets:
//!   1. pre-authorized safe actions (local tests with disposable data, reads),
//!   2. independent decisions (implementation detail, formatting),
//!   3. HITL-required actions (scope changes, destructive/egress, tainted writes).
//!
//! Config comes from repo-local `AGENTS.md` and `.harness.toml`, but only
//! after the workspace has been explicitly trusted (`crate::trust`). Until
//! then the default-safe rules apply: tainted mutations/egress escalate.

use crate::error::TResult;
use crate::trust::TrustState;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Bucket { PreAuthorized, Independent, HitlRequired }

impl Bucket {
    pub fn as_str(&self) -> &'static str {
        match self { Self::PreAuthorized => "pre_authorized", Self::Independent => "independent", Self::HitlRequired => "hitl_required" }
    }
    pub fn requires_hitl(&self) -> bool { *self == Self::HitlRequired }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyConfig {
    #[serde(default)] pub pre_authorized: Vec<String>,
    #[serde(default)] pub independent: Vec<String>,
    #[serde(default)] pub hitl_required: Vec<String>,
    #[serde(skip)] pub source: Option<String>,
}

fn pattern_matches(pattern: &str, tool: &str) -> bool {
    let p = pattern.trim().trim_matches(['"', '\'', ',', ']', '[']).trim();
    if p.is_empty() { return false; }
    if p == "*" { return true; }
    if let Some(prefix) = p.strip_suffix(".*") { return tool.starts_with(prefix); }
    if let Some(prefix) = p.strip_suffix('*') { return tool.starts_with(prefix); }
    p == tool
}

impl PolicyConfig {
    pub fn classify(&self, tool: &str, tainted: bool) -> Bucket {
        if self.hitl_required.iter().any(|p| pattern_matches(p, tool)) { return Bucket::HitlRequired; }
        if self.pre_authorized.iter().any(|p| pattern_matches(p, tool)) { return Bucket::PreAuthorized; }
        if self.independent.iter().any(|p| pattern_matches(p, tool)) { return Bucket::Independent; }
        // Default-safe: CaMeL-tainted mutations/egress escalate; everything
        // else is an independent implementation decision.
        if tainted { Bucket::HitlRequired } else { Bucket::Independent }
    }
    pub fn requires_hitl(&self, tool: &str, tainted: bool) -> bool { self.classify(tool, tainted).requires_hitl() }
    pub fn is_empty(&self) -> bool {
        self.pre_authorized.is_empty() && self.independent.is_empty() && self.hitl_required.is_empty()
    }
    pub fn summary(&self) -> serde_json::Value {
        serde_json::json!({"pre_authorized": self.pre_authorized, "independent": self.independent,
            "hitl_required": self.hitl_required, "source": self.source})
    }
}

fn add_patterns(target: &mut Vec<String>, value: &str) {
    for p in value.split(',') {
        let p = p.trim().trim_matches(['"', '\'', '[', ']']).trim();
        if !p.is_empty() && !target.iter().any(|x| x == p) { target.push(p.to_string()); }
    }
}

/// Hand-parse the small TOML subset used for policy (zero new dependencies).
pub fn parse_harness_toml(text: &str) -> TResult<PolicyConfig> {
    let mut cfg = PolicyConfig::default();
    let mut section = String::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() { continue; }
        if let Some(s) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = s.trim().trim_start_matches("policy.").to_string();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let (k, v) = (k.trim(), v.trim());
        if section == "policy" || section.is_empty() {
            match k {
                "pre_authorized" => add_patterns(&mut cfg.pre_authorized, v),
                "independent" => add_patterns(&mut cfg.independent, v),
                "hitl_required" => add_patterns(&mut cfg.hitl_required, v),
                _ => {}
            }
        }
    }
    cfg.source = Some(".harness.toml".into());
    Ok(cfg)
}

/// Read bullet patterns under AGENTS.md headings that name a bucket.
pub fn parse_agents_md(text: &str) -> PolicyConfig {
    let mut cfg = PolicyConfig::default();
    let mut bucket: Option<&'static str> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('#') {
            let lc = line.to_ascii_lowercase();
            bucket = if lc.contains("pre-authorized") || lc.contains("preauthorized") || lc.contains("safe action") {
                Some("pre")
            } else if lc.contains("independent decision") || lc.contains("independent") {
                Some("independent")
            } else if lc.contains("hitl") || lc.contains("human-in-the-loop") || lc.contains("required action") {
                Some("hitl")
            } else { None };
            continue;
        }
        let item = line.strip_prefix("- ").or_else(|| line.strip_prefix("* ")).unwrap_or("");
        let item = item.trim();
        if item.is_empty() { continue; }
        match bucket {
            Some("pre") => add_patterns(&mut cfg.pre_authorized, item),
            Some("independent") => add_patterns(&mut cfg.independent, item),
            Some("hitl") => add_patterns(&mut cfg.hitl_required, item),
            _ => {}
        }
    }
    cfg.source = Some("AGENTS.md".into());
    cfg
}

fn merge(into: &mut PolicyConfig, from: PolicyConfig) {
    for (a, b) in [
        (&mut into.pre_authorized, from.pre_authorized),
        (&mut into.independent, from.independent),
        (&mut into.hitl_required, from.hitl_required),
    ] {
        for p in b { if !a.contains(&p) { a.push(p); } }
    }
    if from.source.is_some() { into.source = from.source; }
}

/// Load repo-local policy only when the workspace is explicitly trusted.
pub fn load_policy(root: &Path, trust: &TrustState) -> PolicyConfig {
    if !trust.is_trusted(root) { return PolicyConfig::default(); }
    let mut out = PolicyConfig::default();
    if let Ok(text) = std::fs::read_to_string(root.join("AGENTS.md")) { merge(&mut out, parse_agents_md(&text)); }
    if let Ok(text) = std::fs::read_to_string(root.join(".harness.toml")) {
        if let Ok(c) = parse_harness_toml(&text) { merge(&mut out, c); }
    }
    out
}

/// Ungated loader kept for programmatic callers that already own trust.
pub fn load_policy_ungated(root: &Path) -> PolicyConfig {
    load_policy(root, &TrustState { trusted_dirs: vec![root.to_path_buf()] })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn three_bucket_classification() {
        let cfg = PolicyConfig {
            pre_authorized: vec!["sh.run".into(), "fs.read".into()],
            independent: vec!["fs.edit".into()],
            hitl_required: vec!["git.push".into(), "sh.run:network".into()],
            source: None,
        };
        assert_eq!(cfg.classify("sh.run", true), Bucket::PreAuthorized);
        assert_eq!(cfg.classify("fs.edit", true), Bucket::Independent);
        assert_eq!(cfg.classify("git.push", false), Bucket::HitlRequired);
        assert_eq!(cfg.classify("fs.write", false), Bucket::Independent);
        assert_eq!(cfg.classify("fs.write", true), Bucket::HitlRequired);
        assert!(cfg.requires_hitl("git.push", false));
        assert!(!cfg.requires_hitl("sh.run", true));
    }

    #[test]
    fn parses_toml_and_agents_md_buckets() {
        let toml = r#"
[policy]
pre_authorized = ["sh.run", "fs.read"]
independent = ["fs.edit"]
hitl_required = ["git.push"]
"#;
        let c = parse_harness_toml(toml).unwrap();
        assert_eq!(c.pre_authorized, vec!["sh.run", "fs.read"]);
        assert_eq!(c.hitl_required, vec!["git.push"]);
        let md = r#"
# Pre-authorized safe actions
- sh.run
- fs.read
# Independent decisions
- fs.edit
# HITL-required actions
- git.push
"#;
        let a = parse_agents_md(md);
        assert_eq!(a.pre_authorized, vec!["sh.run", "fs.read"]);
        assert_eq!(a.independent, vec!["fs.edit"]);
        assert_eq!(a.hitl_required, vec!["git.push"]);
    }

    #[test]
    fn repo_config_skipped_until_trusted() {
        let dir = std::env::temp_dir().join(format!("airlock-policy-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(".harness.toml"), "[policy]\nhitl_required = [\"git.push\"]\n").unwrap();
        let untrusted = TrustState::default();
        assert!(load_policy(&dir, &untrusted).is_empty(), "untrusted repo config must be skipped");
        let trusted = TrustState { trusted_dirs: vec![dir.clone()] };
        let p = load_policy(&dir, &trusted);
        assert_eq!(p.hitl_required, vec!["git.push"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
