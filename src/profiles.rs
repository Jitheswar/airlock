//! Per-model scaffolding profiles ([`Profiles`]).
//!
//! Frontier models need almost no scaffolding: a ~120-token minimal prompt,
//! native adaptive thinking, and effort set by API parameter. Smaller or
//! cheaper tiers get a plainer guided prompt and lower default effort.
//! Which treatment a model receives is *configuration*, resolved per model
//! id from `[models.<id>]` tables, so upgrading a model or ablating a
//! scaffold is a config edit + `airlock bench`, never a code change.
//!
//! Config file (TOML subset, hand-parsed — zero new dependencies):
//!
//! ```toml
//! [models.default]
//! prompt_profile = "guided"
//! default_effort = "medium"
//!
//! [models.gpt-5]
//! thinking_mode = "adaptive"
//! default_effort = "medium"
//! prompt_profile = "minimal"
//! allow_subagents = true
//! input_per_mtok = 1.25    # optional: enables USD cost reporting in bench
//! output_per_mtok = 10.0
//! ```
//!
//! Search order (later files win per key): `$AIRLOCK_CONFIG`, then
//! `~/.config/airlock/config.toml`, then `<root>/.airlock/config.toml`.
//! All security/determinism boundaries (sandbox isolation, taint/HITL,
//! secret blocking, schema validation, snapshots, masking) are enforced by
//! the broker/session layers and are *not* profile-configurable.

use crate::ir::{Effort, ThinkingMode, SYSTEM_PROMPT, SYSTEM_PROMPT_GUIDED};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptProfile {
    /// ~120-token prompt for frontier models that self-direct natively.
    Minimal,
    /// Plain-steps prompt for smaller/cheaper tiers.
    Guided,
}

impl PromptProfile {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "minimal" => Some(Self::Minimal),
            "guided" => Some(Self::Guided),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self { Self::Minimal => "minimal", Self::Guided => "guided" }
    }
    pub fn prompt(&self) -> &'static str {
        match self { Self::Minimal => SYSTEM_PROMPT, Self::Guided => SYSTEM_PROMPT_GUIDED }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ModelProfile {
    pub model: String,
    pub thinking_mode: ThinkingMode,
    pub default_effort: Effort,
    pub prompt_profile: PromptProfile,
    pub allow_subagents: bool,
    pub input_per_mtok: Option<f64>,
    pub output_per_mtok: Option<f64>,
    /// True when any field came from explicit config (vs tier default).
    pub explicit: bool,
}

impl ModelProfile {
    /// Tier defaults when no config matches. Small/fast model names are
    /// checked first so e.g. `gpt-5-mini` is treated as the small tier even
    /// though it shares the frontier `gpt-5` prefix.
    pub fn tier_default(model: &str) -> Self {
        let m = model.to_ascii_lowercase();
        let small = ["haiku", "mini", "flash", "lightning", "lite", "-air", "small", "fast"]
            .iter().any(|p| m.contains(p));
        let frontier = ["claude-opus", "claude-sonnet", "opus-4", "sonnet-4", "claude-4",
                        "gpt-5", "gpt-4o", "o3", "o4-mini", "gemini-2.5-pro", "gemini-3",
                        "grok-4", "deepseek-r", "kimi-k2"]
            .iter().any(|p| m.contains(p));
        let (prompt_profile, default_effort) = if small {
            (PromptProfile::Guided, Effort::Low)
        } else if frontier {
            (PromptProfile::Minimal, Effort::Medium)
        } else {
            (PromptProfile::Guided, Effort::Medium)
        };
        Self {
            model: model.into(),
            thinking_mode: ThinkingMode::Adaptive,
            default_effort,
            prompt_profile,
            allow_subagents: true,
            input_per_mtok: None,
            output_per_mtok: None,
            explicit: false,
        }
    }
}

/// Single-variable ablation overrides (used by `airlock bench --flag`).
/// Each `Some` replaces exactly one profile field for one run, so a
/// scaffold is only pruned after a measured A/B against the same tasks.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Ablation {
    pub effort: Option<Effort>,
    pub thinking_mode: Option<ThinkingMode>,
    pub prompt_profile: Option<PromptProfile>,
    pub allow_subagents: Option<bool>,
}

impl Ablation {
    pub fn is_empty(&self) -> bool {
        self.effort.is_none() && self.thinking_mode.is_none()
            && self.prompt_profile.is_none() && self.allow_subagents.is_none()
    }
    pub fn names(&self) -> Vec<String> {
        let mut v = Vec::new();
        if self.effort.is_some() { v.push("effort".into()); }
        if self.thinking_mode.is_some() { v.push("thinking_mode".into()); }
        if self.prompt_profile.is_some() { v.push("prompt_profile".into()); }
        if self.allow_subagents.is_some() { v.push("allow_subagents".into()); }
        v
    }
    pub fn apply(&self, mut p: ModelProfile) -> ModelProfile {
        if let Some(e) = self.effort { p.default_effort = e; }
        if let Some(t) = self.thinking_mode { p.thinking_mode = t; }
        if let Some(pp) = self.prompt_profile { p.prompt_profile = pp; }
        if let Some(a) = self.allow_subagents { p.allow_subagents = a; }
        p
    }
}

/// Raw per-model config fields (each independently optional so files merge).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ProfileConfig {
    pub thinking_mode: Option<ThinkingMode>,
    pub default_effort: Option<Effort>,
    pub prompt_profile: Option<PromptProfile>,
    pub allow_subagents: Option<bool>,
    pub input_per_mtok: Option<f64>,
    pub output_per_mtok: Option<f64>,
}

impl ProfileConfig {
    fn apply_to(&self, p: &mut ModelProfile) {
        if let Some(v) = self.thinking_mode { p.thinking_mode = v; }
        if let Some(v) = self.default_effort { p.default_effort = v; }
        if let Some(v) = self.prompt_profile { p.prompt_profile = v; }
        if let Some(v) = self.allow_subagents { p.allow_subagents = v; }
        if let Some(v) = self.input_per_mtok { p.input_per_mtok = Some(v); }
        if let Some(v) = self.output_per_mtok { p.output_per_mtok = Some(v); }
    }
    fn merge_from(&mut self, o: &ProfileConfig) {
        if o.thinking_mode.is_some() { self.thinking_mode = o.thinking_mode; }
        if o.default_effort.is_some() { self.default_effort = o.default_effort; }
        if o.prompt_profile.is_some() { self.prompt_profile = o.prompt_profile; }
        if o.allow_subagents.is_some() { self.allow_subagents = o.allow_subagents; }
        if o.input_per_mtok.is_some() { self.input_per_mtok = o.input_per_mtok; }
        if o.output_per_mtok.is_some() { self.output_per_mtok = o.output_per_mtok; }
    }
    pub fn is_empty(&self) -> bool {
        self.thinking_mode.is_none() && self.default_effort.is_none() && self.prompt_profile.is_none()
            && self.allow_subagents.is_none() && self.input_per_mtok.is_none() && self.output_per_mtok.is_none()
    }
}

#[derive(Debug, Clone, Default)]
pub struct Profiles {
    /// Configured model-id -> fields. Key "" holds `[models.default]`.
    by_model: BTreeMap<String, ProfileConfig>,
}

impl Profiles {
    pub fn empty() -> Self { Self::default() }
    pub fn is_empty(&self) -> bool { self.by_model.is_empty() }
    pub fn configured_models(&self) -> Vec<String> { self.by_model.keys().cloned().collect() }

    /// Resolve the effective profile for a model id:
    /// exact config > longest configured prefix > `[models.default]` > tier default.
    pub fn resolve(&self, model: &str) -> ModelProfile {
        let mut p = ModelProfile::tier_default(model);
        let mut matched: Option<&ProfileConfig> = None;
        if let Some(c) = self.by_model.get(model) { matched = Some(c); }
        if matched.is_none() {
            // family prefix: configured "gpt-5" covers "gpt-5-mini", "gpt-5.2", ...
            let mut best_len = 0usize;
            for (k, c) in &self.by_model {
                if k.is_empty() || k == "default" { continue; }
                if model.starts_with(k.as_str()) && k.len() > best_len {
                    best_len = k.len(); matched = Some(c);
                }
            }
        }
        if matched.is_none() {
            matched = self.by_model.get("default").or_else(|| self.by_model.get(""));
        }
        if let Some(c) = matched {
            c.apply_to(&mut p);
            p.explicit = true;
        }
        p
    }

    /// A profile is "prunable scaffolding" candidate-wise when the model is
    /// frontier-tier; bench decides empirically. This only reports shape.
    pub fn describe(&self, model: &str) -> String {
        let p = self.resolve(model);
        format!("model={} thinking={} effort={} prompt={} subagents={} explicit={}",
            model, p.thinking_mode.as_str(), p.default_effort.as_str(),
            p.prompt_profile.as_str(), p.allow_subagents, p.explicit)
    }
}

/// Parse the TOML subset used by `[models.<id>]` tables. Unknown keys are
/// ignored (forward-compatible); malformed known values are an error.
pub fn parse_config(text: &str) -> Result<Profiles, String> {
    let mut out = Profiles::empty();
    let mut section: Option<String> = None; // model id; "" = [models.default]/[models]
    for (i, raw) in text.lines().enumerate() {
        let line_no = i + 1;
        let line = strip_comment(raw).trim();
        if line.is_empty() { continue; }
        if let Some(sec) = line.strip_prefix('[') {
            let sec = sec.strip_suffix(']').ok_or_else(|| format!("line {line_no}: unterminated section"))?;
            let sec = sec.trim();
            if let Some(rest) = sec.strip_prefix("models.") {
                section = Some(unquote(rest.trim()).to_string());
            } else if sec == "models" {
                section = Some(String::new());
            } else {
                section = None; // other tables: ignored
            }
            continue;
        }
        let Some(eq) = line.find('=') else {
            if section.is_some() { return Err(format!("line {line_no}: expected key = value, got {line:?}")); }
            continue;
        };
        let Some(model) = section.clone() else { continue };
        let key = line[..eq].trim();
        let val = unquote(line[eq + 1..].trim());
        let err = |what: &str| format!("line {line_no}: invalid {what} value {val:?}");
        let cfg = out.by_model.entry(model).or_default();
        match key {
            "thinking_mode" => cfg.thinking_mode = Some(ThinkingMode::parse(val).ok_or_else(|| err(key))?),
            "default_effort" | "effort" => cfg.default_effort = Some(Effort::parse(val).ok_or_else(|| err(key))?),
            "prompt_profile" => cfg.prompt_profile = Some(PromptProfile::parse(val).ok_or_else(|| err(key))?),
            "allow_subagents" => cfg.allow_subagents = Some(parse_bool(val).ok_or_else(|| err(key))?),
            "input_per_mtok" => cfg.input_per_mtok = Some(val.parse::<f64>().map_err(|_| err(key))?),
            "output_per_mtok" => cfg.output_per_mtok = Some(val.parse::<f64>().map_err(|_| err(key))?),
            _ => {} // forward-compatible
        }
    }
    Ok(out)
}

fn parse_bool(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn unquote(s: &str) -> &str {
    (s.strip_prefix('"').and_then(|x| x.strip_suffix('"')))
        .or_else(|| s.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')))
        .unwrap_or(s)
}

fn strip_comment(line: &str) -> &str {
    let mut in_q: Option<char> = None;
    for (i, c) in line.char_indices() {
        match in_q {
            Some(q) if c == q => in_q = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => in_q = Some(c),
            None if c == '#' => return &line[..i],
            _ => {}
        }
    }
    line
}

/// Config candidate paths in increasing precedence.
pub fn config_paths(root: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Ok(x) = std::env::var("AIRLOCK_CONFIG") {
        if !x.is_empty() { v.push(PathBuf::from(x)); }
    }
    v.push(crate::provider::Vault::default_dir().join("config.toml"));
    v.push(root.join(".harness.toml"));
    v.push(root.join(".airlock").join("config.toml"));
    v
}

/// Load profiles with the repo-local gate: user-level config is always read,
/// but `<root>/...` files are skipped until the workspace is trusted.
pub fn load_profiles_gated(root: &Path, trusted: bool) -> Profiles {
    if trusted { return load_profiles_or_default(root); }
    let mut merged = Profiles::empty();
    let mut first_err: Option<String> = None;
    let explicit = std::env::var("AIRLOCK_CONFIG").ok().map(PathBuf::from);
    for path in config_paths(root) {
        // An explicitly supplied config is always honoured; only implicit
        // workspace-local files are gated by trust.
        if path.starts_with(root) && explicit.as_ref() != Some(&path) { continue; }
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        match parse_config(&text) {
            Ok(parsed) => for (k, c) in parsed.by_model { merged.by_model.entry(k).or_default().merge_from(&c); },
            Err(e) => if first_err.is_none() { first_err = Some(format!("{}: {e}", path.display())); },
        }
    }
    if let Some(e) = first_err { eprintln!("warning: profile config partially invalid ({e}); using parsed entries"); }
    merged
}

/// Load and merge all config files that exist (later wins per key).
/// Missing files are fine; malformed files are reported, not fatal —
/// the caller logs the error and proceeds with what parsed before it.
pub fn load_profiles(root: &Path) -> Result<Profiles, String> {
    let mut merged = Profiles::empty();
    let mut first_err: Option<String> = None;
    for path in config_paths(root) {
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        match parse_config(&text) {
            Ok(parsed) => {
                for (k, c) in parsed.by_model {
                    merged.by_model.entry(k).or_default().merge_from(&c);
                }
            }
            Err(e) => {
                if first_err.is_none() { first_err = Some(format!("{}: {e}", path.display())); }
            }
        }
    }
    match first_err {
        Some(e) if merged.is_empty() => Err(e),
        Some(e) => {
            eprintln!("warning: profile config partially invalid ({e}); using parsed entries");
            Ok(merged)
        }
        None => Ok(merged),
    }
}

/// Load profiles, falling back to tier defaults with a stderr note on error.
pub fn load_profiles_or_default(root: &Path) -> Profiles {
    match load_profiles(root) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("warning: ignoring invalid profile config ({e})");
            Profiles::empty()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_defaults_by_model_class() {
        let f = Profiles::empty().resolve("claude-sonnet-4-5");
        assert_eq!(f.prompt_profile, PromptProfile::Minimal);
        assert_eq!(f.default_effort, Effort::Medium);
        assert_eq!(f.thinking_mode, ThinkingMode::Adaptive);
        assert!(!f.explicit);
        // small/fast names win over frontier prefixes
        assert_eq!(Profiles::empty().resolve("gpt-5-mini").prompt_profile, PromptProfile::Guided);
        assert_eq!(Profiles::empty().resolve("gpt-5-mini").default_effort, Effort::Low);
        assert_eq!(Profiles::empty().resolve("claude-haiku-4-5").default_effort, Effort::Low);
        assert_eq!(Profiles::empty().resolve("gemini-2.5-flash").prompt_profile, PromptProfile::Guided);
        // unknown models get the safe guided treatment
        assert_eq!(Profiles::empty().resolve("some-random-model").prompt_profile, PromptProfile::Guided);
    }

    #[test]
    fn parse_and_resolve_config() {
        let text = r#"
            # comment
            [models.default]
            prompt_profile = "guided"
            default_effort = "medium"

            [models.gpt-5]
            prompt_profile = "minimal"
            thinking_mode = "off"
            allow_subagents = false
            input_per_mtok = 1.25
            output_per_mtok = 10.0
            future_key = "ignored"
        "#;
        let ps = parse_config(text).unwrap();
        let gpt5 = ps.resolve("gpt-5");
        assert_eq!(gpt5.prompt_profile, PromptProfile::Minimal);
        assert_eq!(gpt5.thinking_mode, ThinkingMode::Off);
        assert!(!gpt5.allow_subagents);
        assert_eq!(gpt5.input_per_mtok, Some(1.25));
        assert!(gpt5.explicit);
        // family prefix: gpt-5 config covers gpt-5.2
        assert_eq!(ps.resolve("gpt-5.2").thinking_mode, ThinkingMode::Off);
        // default section applies elsewhere
        let other = ps.resolve("llama-3");
        assert_eq!(other.prompt_profile, PromptProfile::Guided);
        assert_eq!(other.default_effort, Effort::Medium);
        assert!(other.explicit);
        // exact tier still minimal for frontier when config silent on prompt
        let text2 = "[models.claude-sonnet-4-5]\ndefault_effort = \"high\"\n";
        let p2 = parse_config(text2).unwrap().resolve("claude-sonnet-4-5");
        assert_eq!(p2.prompt_profile, PromptProfile::Minimal);
        assert_eq!(p2.default_effort, Effort::High);
    }

    #[test]
    fn parse_rejects_bad_values() {
        assert!(parse_config("[models.x]\ndefault_effort = \"turbo\"").is_err());
        assert!(parse_config("[models.x]\nthinking_mode = \"sometimes\"").is_err());
        assert!(parse_config("[models.x]\nallow_subagents = \"yes\"").is_err());
        assert!(parse_config("[models.x\ndefault_effort = \"low\"").is_err());
    }

    #[test]
    fn ablation_overrides_single_fields() {
        let base = Profiles::empty().resolve("claude-sonnet-4-5");
        let ab = Ablation { prompt_profile: Some(PromptProfile::Guided), ..Default::default() };
        let out = ab.apply(base.clone());
        assert_eq!(out.prompt_profile, PromptProfile::Guided);
        assert_eq!(out.default_effort, base.default_effort);
        assert_eq!(out.thinking_mode, base.thinking_mode);
        assert_eq!(ab.names(), vec!["prompt_profile".to_string()]);
        assert!(Ablation::default().is_empty());
    }

    #[test]
    fn load_profiles_from_workspace_file() {
        let dir = std::env::temp_dir().join(format!("airlock-prof-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".airlock")).unwrap();
        std::fs::write(dir.join(".airlock/config.toml"),
            "[models.gpt-5]\ndefault_effort = \"high\"\ninput_per_mtok = 2.5\n").unwrap();
        // isolate from the developer's real user config by pointing AIRLOCK_CONFIG at nothing
        let save = std::env::var("AIRLOCK_CONFIG").ok();
        std::env::set_var("AIRLOCK_CONFIG", dir.join("does-not-exist.toml"));
        std::env::set_var("XDG_CONFIG_HOME", dir.join("no-xdg"));
        let ps = load_profiles(&dir).unwrap();
        match save { Some(v) => std::env::set_var("AIRLOCK_CONFIG", v), None => std::env::remove_var("AIRLOCK_CONFIG") }
        std::env::remove_var("XDG_CONFIG_HOME");
        let p = ps.resolve("gpt-5");
        assert_eq!(p.default_effort, Effort::High);
        assert_eq!(p.input_per_mtok, Some(2.5));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
