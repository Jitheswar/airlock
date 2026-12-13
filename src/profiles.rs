//! Per-model scaffolding profiles ([`Profiles`]).
//!
//! Frontier models need almost no scaffolding: a ~120-token minimal prompt,
//! native adaptive thinking, and effort set by API parameter. Smaller or
//! cheaper tiers get a plainer guided prompt and lower default effort.
//! Which treatment a model receives is *configuration*, resolved per model
//! id from `[models.<id>]` tables, so upgrading a model or ablating a
//! scaffold is a config edit + `airlock bench`, never a code change.
//!
//! Config file:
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
//! Search order (later files win per key): user config, trusted workspace
//! config, then the explicitly selected `$AIRLOCK_CONFIG` file.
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
    /// Subscriptions defer to their CLI unless the user chose an effort.
    pub effort_configured: bool,
    pub prompt_profile: PromptProfile,
    pub allow_subagents: bool,
    pub context_window: Option<usize>,
    pub auto_compact: bool,
    pub input_per_mtok: Option<f64>,
    pub output_per_mtok: Option<f64>,
    pub cache_read_per_mtok: Option<f64>,
    pub cache_write_per_mtok: Option<f64>,
    /// True when any field came from explicit config (vs tier default).
    pub explicit: bool,
}

impl ModelProfile {
    /// Tier defaults when no config matches. Small/fast model names are
    /// checked first so e.g. `gpt-5-mini` is treated as the small tier even
    /// though it shares the frontier `gpt-5` prefix.
    pub fn tier_default(model: &str) -> Self {
        let m = model.to_ascii_lowercase();
        // Match whole name components. "mini" occurs inside both "gemini"
        // and "minimax", neither of which marks a small model by itself.
        let small = m.split(|c: char| !c.is_ascii_alphanumeric()).any(|word| {
            matches!(word, "haiku" | "mini" | "nano" | "luna" | "flash" | "flashx" | "lightning" |
                "lite" | "air" | "small" | "fast")
        });
        let frontier = matches!(m.as_str(), "opus" | "sonnet" | "fable")
            || ["claude-opus", "claude-sonnet", "claude-fable", "claude-mythos",
                "opus-4", "sonnet-4", "claude-4", "gpt-5", "gpt-6", "gpt-4o", "o3",
                "gemini-2.5-pro", "gemini-3", "gemini-4", "grok-4", "deepseek-r", "kimi-k2"]
                .iter().any(|p| m.contains(p));
        let prompt_profile = if frontier && !small { PromptProfile::Minimal } else { PromptProfile::Guided };
        // Keep Gemini's low-cost default independent of prompt length.
        let default_effort = if small || m.contains("gemini-") { Effort::Low } else { Effort::Medium };
        Self {
            model: model.into(),
            thinking_mode: ThinkingMode::Adaptive,
            default_effort,
            effort_configured: false,
            prompt_profile,
            allow_subagents: true,
            context_window: None,
            auto_compact: true,
            input_per_mtok: None,
            output_per_mtok: None,
            cache_read_per_mtok: None,
            cache_write_per_mtok: None,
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
    pub context_window: Option<usize>,
    pub auto_compact: Option<bool>,
    pub input_per_mtok: Option<f64>,
    pub output_per_mtok: Option<f64>,
    pub cache_read_per_mtok: Option<f64>,
    pub cache_write_per_mtok: Option<f64>,
}

impl ProfileConfig {
    fn apply_to(&self, p: &mut ModelProfile) {
        if let Some(v) = self.thinking_mode { p.thinking_mode = v; }
        if let Some(v) = self.default_effort { p.default_effort = v; p.effort_configured = true; }
        if let Some(v) = self.prompt_profile { p.prompt_profile = v; }
        if let Some(v) = self.allow_subagents { p.allow_subagents = v; }
        if let Some(v) = self.context_window { p.context_window = Some(v); }
        if let Some(v) = self.auto_compact { p.auto_compact = v; }
        if let Some(v) = self.input_per_mtok { p.input_per_mtok = Some(v); }
        if let Some(v) = self.output_per_mtok { p.output_per_mtok = Some(v); }
        if let Some(v) = self.cache_read_per_mtok { p.cache_read_per_mtok = Some(v); }
        if let Some(v) = self.cache_write_per_mtok { p.cache_write_per_mtok = Some(v); }
    }
    fn merge_from(&mut self, o: &ProfileConfig) {
        if o.thinking_mode.is_some() { self.thinking_mode = o.thinking_mode; }
        if o.default_effort.is_some() { self.default_effort = o.default_effort; }
        if o.prompt_profile.is_some() { self.prompt_profile = o.prompt_profile; }
        if o.allow_subagents.is_some() { self.allow_subagents = o.allow_subagents; }
        if o.context_window.is_some() { self.context_window = o.context_window; }
        if o.auto_compact.is_some() { self.auto_compact = o.auto_compact; }
        if o.input_per_mtok.is_some() { self.input_per_mtok = o.input_per_mtok; }
        if o.output_per_mtok.is_some() { self.output_per_mtok = o.output_per_mtok; }
        if o.cache_read_per_mtok.is_some() { self.cache_read_per_mtok = o.cache_read_per_mtok; }
        if o.cache_write_per_mtok.is_some() { self.cache_write_per_mtok = o.cache_write_per_mtok; }
    }
    pub fn is_empty(&self) -> bool {
        self.thinking_mode.is_none() && self.default_effort.is_none() && self.prompt_profile.is_none()
            && self.context_window.is_none() && self.auto_compact.is_none()
            && self.allow_subagents.is_none() && self.input_per_mtok.is_none() && self.output_per_mtok.is_none()
            && self.cache_read_per_mtok.is_none() && self.cache_write_per_mtok.is_none()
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

    /// Resolve the effective profile for a model id:
    /// exact config > longest configured prefix > `[models.default]` > tier default.
    pub fn resolve(&self, model: &str) -> ModelProfile {
        let mut p = ModelProfile::tier_default(model);
        let defaults = self.by_model.get("default").or_else(|| self.by_model.get(""));
        if let Some(c) = defaults { c.apply_to(&mut p); }
        let model_lc = model.to_ascii_lowercase();
        let exact = self.by_model.get(model).or_else(|| {
            self.by_model
                .iter()
                .find(|(k, _)| !k.is_empty() && k.as_str() != "default" && k.eq_ignore_ascii_case(model))
                .map(|(_, c)| c)
        });
        let matching = exact.or_else(|| {
            self.by_model
                .iter()
                .filter(|(prefix, _)| {
                    let p_lc = prefix.to_ascii_lowercase();
                    !p_lc.is_empty()
                        && p_lc != "default"
                        && model_lc.starts_with(&p_lc)
                        && model_lc
                            .as_bytes()
                            .get(p_lc.len())
                            .is_some_and(|b| matches!(b, b'-' | b'_' | b'.' | b'/' | b':'))
                })
                .max_by_key(|(prefix, _)| prefix.len())
                .map(|(_, config)| config)
        });
        if let Some(c) = matching { c.apply_to(&mut p); }
        p.explicit = defaults.is_some() || matching.is_some();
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

pub fn parse_config(text: &str) -> Result<Profiles, String> {
    let config: toml::Table = toml::from_str(text).map_err(|e| e.to_string())?;
    let Some(models) = config.get("models") else { return Ok(Profiles::empty()); };
    let models = models.as_table().ok_or("[models] must be a table")?;
    let mut profiles = Profiles::empty();
    read_models(models, "", &mut profiles)?;
    Ok(profiles)
}

fn read_models(table: &toml::Table, model: &str, profiles: &mut Profiles) -> Result<(), String> {
    let mut config = ProfileConfig::default();
    for (key, value) in table {
        let error = || format!("invalid models.{model}.{key} value {value}");
        let string = || value.as_str().ok_or_else(error);
        match key.as_str() {
            "thinking_mode" => config.thinking_mode = Some(ThinkingMode::parse(string()?).ok_or_else(error)?),
            "default_effort" | "effort" => config.default_effort = Some(Effort::parse(string()?).ok_or_else(error)?),
            "prompt_profile" => config.prompt_profile = Some(PromptProfile::parse(string()?).ok_or_else(error)?),
            "allow_subagents" => config.allow_subagents = Some(value.as_bool().ok_or_else(error)?),
            "auto_compact" => config.auto_compact = Some(value.as_bool().ok_or_else(error)?),
            "context_window" => {
                config.context_window = Some(value.as_integer().and_then(|n| usize::try_from(n).ok())
                    .filter(|n| (4096..=2_000_000).contains(n)).ok_or_else(error)?);
            }
            "input_per_mtok" | "output_per_mtok" | "cache_read_per_mtok" | "cache_write_per_mtok" => {
                let price = value.as_float().or_else(|| value.as_integer().map(|n| n as f64))
                    .filter(|v| v.is_finite() && *v >= 0.0).ok_or_else(error)?;
                match key.as_str() {
                    "input_per_mtok" => config.input_per_mtok = Some(price),
                    "output_per_mtok" => config.output_per_mtok = Some(price),
                    "cache_read_per_mtok" => config.cache_read_per_mtok = Some(price),
                    _ => config.cache_write_per_mtok = Some(price),
                }
            }
            _ => if let Some(child) = value.as_table() {
                let child_model = if model.is_empty() { key.clone() } else { format!("{model}.{key}") };
                read_models(child, &child_model, profiles)?;
            },
        }
    }
    if !config.is_empty() { profiles.by_model.insert(model.into(), config); }
    Ok(())
}

pub(crate) fn config_paths(root: &Path, trusted: bool) -> Vec<(PathBuf, bool)> {
    let mut paths = vec![(crate::provider::Vault::default_dir().join("config.toml"), false)];
    if trusted {
        paths.push((root.join(".harness.toml"), false));
        paths.push((root.join(".airlock").join("config.toml"), false));
    }
    if let Some(path) = std::env::var_os("AIRLOCK_CONFIG").filter(|p| !p.is_empty()) {
        paths.push((path.into(), true));
    }
    paths
}

pub fn load_profiles_gated(root: &Path, trusted: bool) -> Result<Profiles, String> {
    load_config_paths(config_paths(root, trusted))
}

fn load_config_paths(paths: impl IntoIterator<Item = (PathBuf, bool)>) -> Result<Profiles, String> {
    let mut profiles = Profiles::empty();
    for (path, explicit) in paths {
        let context = |error| format!("{}: {error}", path.display());
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if !explicit && e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(context(e.to_string())),
        };
        let parsed = parse_config(&text).map_err(context)?;
        for (model, config) in parsed.by_model {
            profiles.by_model.entry(model).or_default().merge_from(&config);
        }
    }
    Ok(profiles)
}

pub fn load_profiles(root: &Path) -> Result<Profiles, String> {
    load_profiles_gated(root, true)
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
        for name in ["openai/gpt-6.3-astra", "gemini-4-neon", "gemini-2.5-pro", "claude-fable-5-2", "opus", "sonnet"] {
            assert_eq!(Profiles::empty().resolve(name).prompt_profile, PromptProfile::Minimal, "{name}");
        }
        assert_eq!(Profiles::empty().resolve("gemini-4-hydrogen").default_effort, Effort::Low);
        assert_eq!(Profiles::empty().resolve("gemini-3.8-flash").prompt_profile, PromptProfile::Guided);
        assert_eq!(Profiles::empty().resolve("MiniMax-M4").default_effort, Effort::Medium);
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
            context_window = 128000
            auto_compact = false
            input_per_mtok = 1.25
            output_per_mtok = 10.0
            future_key = "ignored"
        "#;
        let ps = parse_config(text).unwrap();
        let gpt5 = ps.resolve("gpt-5");
        assert_eq!(gpt5.prompt_profile, PromptProfile::Minimal);
        assert_eq!(gpt5.thinking_mode, ThinkingMode::Off);
        assert!(!gpt5.allow_subagents);
        assert!(!gpt5.auto_compact);
        assert_eq!(gpt5.context_window, Some(128_000));
        assert!(ps.resolve("another-model").auto_compact);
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
        for field in ["context_window = -1", "context_window = 2000001", "auto_compact = 1"] {
            assert!(parse_config(&format!("[models.x]\n{field}")).is_err());
        }
        assert!(parse_config("[models.x]\ncontext_window = 1000000").is_ok());
        assert!(parse_config("[models.x]\ndefault_effort = \"turbo\"").is_err());
        assert!(parse_config("[models.x]\nthinking_mode = \"sometimes\"").is_err());
        assert!(parse_config("[models.x]\nallow_subagents = \"yes\"").is_err());
        assert!(parse_config("[models.x\ndefault_effort = \"low\"").is_err());
        assert_eq!(Profiles::empty().resolve("gpt-6-luna").prompt_profile, PromptProfile::Guided);
        assert_eq!(Profiles::empty().resolve("gpt-5-nano").prompt_profile, PromptProfile::Guided);
        let p = parse_config("[models.gpt-5]\ndefault_effort = \"low\"").unwrap();
        assert_eq!(p.resolve("GPT-5-turbo").default_effort, Effort::Low);
        assert_eq!(p.resolve("gpt-50").default_effort, Effort::Medium);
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
        let fixture = tempfile::tempdir().unwrap();
        let dir = fixture.path().to_owned();
        std::fs::create_dir_all(dir.join(".airlock")).unwrap();
        std::fs::write(dir.join(".airlock/config.toml"),
            "[models.gpt-5]\ndefault_effort = \"high\"\ninput_per_mtok = 2.5\n").unwrap();
        let ps = load_config_paths([(dir.join(".airlock/config.toml"), true)]).unwrap();
        let p = ps.resolve("gpt-5");
        assert_eq!(p.default_effort, Effort::High);
        assert_eq!(p.input_per_mtok, Some(2.5));
    }
}
