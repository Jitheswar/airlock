//! Local model choices. Opening a picker never sends credentials to a model-list endpoint.
use super::{provider, provider_configured, subscription_of_spec, Vault, Vendor};
use airlock::effort::available as available_efforts;
use airlock::ir::Effort;
use airlock::profiles::ModelProfile;
use airlock::routing::{RoutingPolicy, Tier};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{IsTerminal as _, Read as _};
use std::path::PathBuf;

const MAX_CURATED: usize = 5;
const MAX_PREFS_BYTES: usize = 64 * 1024;
const MAX_FAVORITES_PER_PROVIDER: usize = 8;
const MAX_RECENT_PER_PROVIDER: usize = 3;
const MAX_CONNECTED_PROVIDERS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refresh {
    Public,
    Codex,
    Gemini,
}

impl clap::ValueEnum for Refresh {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Public, Self::Codex, Self::Gemini]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::Public => clap::builder::PossibleValue::new("public"),
            Self::Codex => clap::builder::PossibleValue::new("codex"),
            Self::Gemini => clap::builder::PossibleValue::new("gemini"),
        })
    }
}

impl Refresh {
    pub fn source(self) -> &'static str {
        match self {
            Self::Public => "Models.dev",
            Self::Codex => "Codex CLI",
            Self::Gemini => "Antigravity CLI",
        }
    }

    pub fn vendor(self) -> Option<Vendor> {
        match self {
            Self::Public => None,
            Self::Gemini => Some(Vendor::Gemini),
            Self::Codex => Some(Vendor::Codex),
        }
    }

    pub fn run(self) -> anyhow::Result<String> {
        use airlock::catalog::{refresh_subscription, Catalog};
        let count = match self.vendor() {
            None => Catalog::refresh(),
            Some(vendor) => refresh_subscription(vendor),
        }?;
        let unit = if count == 1 { "model ID" } else { "model IDs" };
        Ok(format!("Updated {count} {unit} from {}", self.source()))
    }

    pub fn command(text: &str) -> Option<anyhow::Result<Self>> {
        let mut parts = text.split_whitespace();
        if !matches!(parts.next()?, "/model" | "/models") || parts.next()? != "refresh" {
            return None;
        }
        let parsed = <Self as clap::ValueEnum>::from_str(parts.next().unwrap_or("public"), false);
        Some(match (parsed, parts.next()) {
            (Ok(source), None) => Ok(source),
            _ => Err(anyhow::anyhow!("Use /models refresh [public|codex|gemini]")),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelRole {
    Flagship,
    Balanced,
    Fast,
    General,
}

impl ModelRole {
    pub fn label(self) -> &'static str {
        match self {
            Self::Flagship => "flagship",
            Self::Balanced => "balanced",
            Self::Fast => "fast",
            Self::General => "",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelItem {
    pub id: String,
    pub role: ModelRole,
    pub active: bool,
    pub favorite: bool,
    pub recent: bool,
    pub curated: bool,
    pub context_k: Option<usize>,
    pub effort_summary: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderTab {
    pub id: String,
    pub label: String,
    pub is_subscription: bool,
    pub curated_count: usize,
    pub total_count: usize,
    pub items: Vec<ModelItem>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ModelPrefs {
    #[serde(default)]
    connected: Vec<String>,
    #[serde(default)]
    favorites: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    recent: BTreeMap<String, Vec<String>>,
}

fn valid_provider_id(id: &str) -> bool {
    subscription_of_spec(id).is_some() || provider::provider_info(id).is_some()
}

pub(super) fn valid_model_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.chars().any(|c| c.is_control() || c.is_whitespace())
}

impl ModelPrefs {
    fn path(vault: &Vault) -> PathBuf {
        vault.dir().join("model-prefs.json")
    }

    fn load(vault: &Vault) -> Self {
        let Ok(file) = std::fs::File::open(Self::path(vault)) else {
            return Self::default();
        };
        let mut bytes = Vec::new();
        if file
            .take(MAX_PREFS_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .is_err()
            || bytes.len() > MAX_PREFS_BYTES
        {
            return Self::default();
        }
        let mut prefs: Self = serde_json::from_slice(&bytes).unwrap_or_default();
        prefs.sanitize();
        prefs
    }

    fn sanitize(&mut self) {
        let mut seen_connected = BTreeSet::new();
        self.connected
            .retain(|id| valid_provider_id(id) && seen_connected.insert(id.clone()));
        self.connected.truncate(MAX_CONNECTED_PROVIDERS);

        self.favorites.retain(|pid, _| valid_provider_id(pid));
        for list in self.favorites.values_mut() {
            let mut seen = BTreeSet::new();
            list.retain(|m| valid_model_id(m) && seen.insert(m.clone()));
            list.truncate(MAX_FAVORITES_PER_PROVIDER);
        }

        self.recent.retain(|pid, _| valid_provider_id(pid));
        for list in self.recent.values_mut() {
            let mut seen = BTreeSet::new();
            list.retain(|m| valid_model_id(m) && seen.insert(m.clone()));
            list.truncate(MAX_RECENT_PER_PROVIDER);
        }
    }

    fn save(&self, vault: &Vault) {
        let mut copy = self.clone();
        copy.sanitize();
        if let Ok(mut bytes) = serde_json::to_vec_pretty(&copy) {
            bytes.push(b'\n');
            let _ = airlock::kv::atomic_write_private(&Self::path(vault), &bytes);
        }
    }
}

pub fn record_connected(vault: &Vault, provider_id: &str) {
    if !valid_provider_id(provider_id) {
        return;
    }
    let mut prefs = ModelPrefs::load(vault);
    prefs.connected.retain(|id| id != provider_id);
    prefs.connected.insert(0, provider_id.to_owned());
    prefs.save(vault);
}

pub fn remove_connected(vault: &Vault, provider_id: &str) {
    let mut prefs = ModelPrefs::load(vault);
    let before = prefs.connected.len();
    prefs.connected.retain(|id| id != provider_id);
    if prefs.connected.len() != before {
        prefs.save(vault);
    }
}

pub fn record_selection(vault: &Vault, spec: &str) {
    let (provider_id, model) = split(spec);
    if !valid_provider_id(provider_id)
        || model.is_empty()
        || model == "default"
        || !valid_model_id(model)
    {
        return;
    }
    let mut prefs = ModelPrefs::load(vault);
    let list = prefs.recent.entry(provider_id.to_owned()).or_default();
    list.retain(|m| m != model);
    list.insert(0, model.to_owned());
    list.truncate(MAX_RECENT_PER_PROVIDER);
    prefs.save(vault);
}

pub fn toggle_favorite(vault: &Vault, provider_id: &str, model: &str) -> bool {
    if !valid_provider_id(provider_id) || !valid_model_id(model) || model == "default" {
        return false;
    }
    let mut prefs = ModelPrefs::load(vault);
    let list = prefs.favorites.entry(provider_id.to_owned()).or_default();
    let now_favorite = if let Some(idx) = list.iter().position(|m| m == model) {
        list.remove(idx);
        false
    } else {
        list.insert(0, model.to_owned());
        list.truncate(MAX_FAVORITES_PER_PROVIDER);
        true
    };
    if list.is_empty() {
        prefs.favorites.remove(provider_id);
    }
    prefs.save(vault);
    now_favorite
}

pub fn split(spec: &str) -> (&str, &str) {
    if let Some(rest) = spec.strip_prefix("sub:") {
        let id = rest.split(':').next().unwrap_or("");
        let provider = &spec[..4 + id.len()];
        return (
            provider,
            rest.split_once(':').map_or("", |(_, model)| model),
        );
    }
    let (id, model, _) = provider::split_spec(spec);
    (id, model)
}

pub fn subscription_model(spec: &str) -> Option<&str> {
    subscription_of_spec(spec)?;
    let (_, model) = split(spec);
    (!model.is_empty() && model != "default").then_some(model)
}

/// Signing in should activate the provider without discarding a custom
/// endpoint or an explicit model on an already selected provider.
pub fn activate_login(providers: &mut Vec<String>, id: &str) {
    if !providers.first().is_some_and(|spec| split(spec).0 == id) {
        *providers = vec![id.to_owned()];
    }
}

fn base_provider_id(id: &str) -> &str {
    match id {
        "sub:claude" => "anthropic",
        "sub:codex" => "openai",
        "sub:gemini" => "gemini",
        _ => id,
    }
}

fn is_small_model_name(id: &str) -> bool {
    let lower = id.to_ascii_lowercase();
    lower.split(|c: char| !c.is_ascii_alphanumeric()).any(|word| {
        matches!(
            word,
            "haiku"
                | "mini"
                | "nano"
                | "luna"
                | "flash"
                | "flashx"
                | "lightning"
                | "lite"
                | "air"
                | "small"
                | "fast"
        )
    })
}

fn is_two_digit_month(s: &str) -> bool {
    s.len() == 2 && s.bytes().all(|b| b.is_ascii_digit()) && (1..=12).contains(&s.parse::<u8>().unwrap_or(0))
}

fn is_two_digit_day(s: &str) -> bool {
    s.len() == 2 && s.bytes().all(|b| b.is_ascii_digit()) && (1..=31).contains(&s.parse::<u8>().unwrap_or(0))
}

fn is_noise_segment(seg: &str) -> bool {
    if seg.len() == 8 && seg.starts_with("20") && seg.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if seg.len() == 4 && seg.bytes().all(|b| b.is_ascii_digit()) {
        let head = &seg[..2];
        let tail = &seg[2..];
        if seg.starts_with("202") || seg.starts_with("203") {
            return true;
        }
        if is_two_digit_month(head) && is_two_digit_day(tail) {
            return true;
        }
        if (24..=29).contains(&head.parse::<u8>().unwrap_or(0)) && is_two_digit_month(tail) {
            return true;
        }
    }
    false
}

pub fn is_noise_model(id: &str) -> bool {
    let lower = id.to_ascii_lowercase();
    if lower.starts_with('~')
        || lower.ends_with(":tee")
        || lower.ends_with(":free")
        || lower.ends_with("-latest")
        || lower.ends_with("-preview")
        || lower.contains("-healthcare")
        || lower.contains("-legal")
        || lower.contains("-customtools")
        || lower.contains("-contributor")
        || lower.contains("-non-reasoning")
        || lower.contains("safeguard")
    {
        return true;
    }
    let clean = lower
        .split_once(':')
        .map_or(lower.as_str(), |(name, _)| name);
    let tail = clean.rsplit_once('/').map_or(clean, |(_, name)| name);
    let parts: Vec<&str> = tail.split('-').collect();
    if parts.iter().any(|seg| is_noise_segment(seg)) {
        return true;
    }
    for pair in parts.windows(2) {
        if is_two_digit_month(pair[0]) && is_two_digit_day(pair[1]) {
            return true;
        }
    }
    false
}

fn generic_family(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    let base = lower.split_once(':').map_or(lower.as_str(), |(b, _)| b);
    for tier in ["flashx", "flash", "turbo", "air", "lite", "mini", "nano", "pro"] {
        if base
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|tok| tok == tier)
        {
            return tier.to_owned();
        }
    }
    let prefix = base
        .split(|c: char| !c.is_ascii_alphabetic())
        .find(|tok| !tok.is_empty())
        .unwrap_or(base);
    format!("{prefix}-base")
}

fn model_family(provider_id: &str, id: &str) -> String {
    let lower = id.to_ascii_lowercase();
    match provider_id {
        "anthropic" | "sub:claude" => {
            for line in ["opus", "sonnet", "haiku", "fable", "mythos"] {
                if lower.contains(line) {
                    return line.to_owned();
                }
            }
            generic_family(&lower)
        }
        "openai" | "sub:codex" => {
            for line in ["codex", "astra", "terra", "sol", "luna"] {
                if lower.contains(line) {
                    return line.to_owned();
                }
            }
            if lower.contains("mini") || lower.contains("nano") {
                "mini".to_owned()
            } else if lower.contains("pro") {
                "pro".to_owned()
            } else {
                generic_family(&lower)
            }
        }
        "gemini" | "sub:gemini" => {
            if lower.contains("flash-lite") {
                "flash-lite".to_owned()
            } else if lower.contains("flash") {
                "flash".to_owned()
            } else if lower.contains("gemma") {
                "gemma".to_owned()
            } else {
                for line in ["neon", "hydrogen", "carbon", "pro"] {
                    if lower.contains(line) {
                        return line.to_owned();
                    }
                }
                generic_family(&lower)
            }
        }
        "openrouter" => {
            if let Some((vendor, model)) = lower.split_once('/') {
                let sub = if model.contains("claude") {
                    model_family("anthropic", model)
                } else if model.contains("gpt") || model.contains("codex") {
                    model_family("openai", model)
                } else if model.contains("gemini") || model.contains("gemma") {
                    model_family("gemini", model)
                } else {
                    generic_family(model)
                };
                format!("{vendor}/{sub}")
            } else {
                generic_family(&lower)
            }
        }
        "copilot" => {
            if lower.contains("claude") {
                format!("claude-{}", model_family("anthropic", &lower))
            } else if lower.contains("gpt") || lower.contains("codex") {
                format!("gpt-{}", model_family("openai", &lower))
            } else if lower.contains("gemini") {
                format!("gemini-{}", model_family("gemini", &lower))
            } else if lower.contains("mai-code") {
                "mai-code".to_owned()
            } else if lower.contains("grok") {
                "grok".to_owned()
            } else {
                generic_family(&lower)
            }
        }
        _ => generic_family(&lower),
    }
}

fn openrouter_vendor(id: &str) -> &str {
    id.split_once('/').map_or("", |(vendor, _)| vendor)
}

fn is_preferred_openrouter_vendor(id: &str) -> bool {
    matches!(
        openrouter_vendor(id),
        "openai" | "anthropic" | "google" | "deepseek" | "x-ai" | "z-ai" | "qwen"
    )
}

struct CurateState<'a> {
    provider_id: &'a str,
    all: &'a [String],
    is_openrouter: bool,
    picked: Vec<String>,
    picked_set: BTreeSet<String>,
    seen_families: BTreeSet<String>,
    seen_vendors: BTreeSet<String>,
}

impl<'a> CurateState<'a> {
    fn push(&mut self, id: &str, mark_family: bool) -> bool {
        if !self.all.iter().any(|m| m == id) || !self.picked_set.insert(id.to_owned()) {
            return false;
        }
        if mark_family {
            self.seen_families.insert(model_family(self.provider_id, id));
        }
        if self.is_openrouter {
            let v = openrouter_vendor(id);
            if !v.is_empty() {
                self.seen_vendors.insert(v.to_owned());
            }
        }
        self.picked.push(id.to_owned());
        true
    }
}

fn curated_ids_for(
    provider_id: &str,
    active_model: Option<&str>,
    all: &[String],
    prefs: &ModelPrefs,
) -> Vec<String> {
    let mut state = CurateState {
        provider_id,
        all,
        is_openrouter: provider_id == "openrouter",
        picked: Vec::new(),
        picked_set: BTreeSet::new(),
        seen_families: BTreeSet::new(),
        seen_vendors: BTreeSet::new(),
    };

    if let Some(active) = active_model.filter(|m| !m.is_empty() && *m != "default") {
        state.push(active, false);
    }
    if let Some(favs) = prefs.favorites.get(provider_id) {
        for fav in favs {
            state.push(fav, false);
        }
    }
    if let Some(recents) = prefs.recent.get(provider_id) {
        let mut added_recent = 0;
        for rec in recents {
            if added_recent >= 2 {
                break;
            }
            if state.push(rec, false) {
                added_recent += 1;
            }
        }
    }

    if all.len() <= MAX_CURATED {
        for id in all {
            state.push(id, false);
        }
        return state.picked;
    }

    let cap = state.picked.len().max(MAX_CURATED);
    let info = provider::provider_info(base_provider_id(provider_id));

    // 1. Balanced default model for the provider.
    if let Some(default_model) = info.as_ref().map(|i| i.default_model) {
        if state.picked.len() < cap {
            state.push(default_model, true);
        }
    }

    // 2. Top flagship: newest non-noise, non-small model in an unseen family.
    if state.picked.len() < cap {
        let flagship = if state.is_openrouter {
            all.iter().find(|id| {
                !state.picked_set.contains(*id)
                    && is_preferred_openrouter_vendor(id)
                    && !is_noise_model(id)
                    && !is_small_model_name(id)
                    && !state.seen_families.contains(&model_family(provider_id, id))
            })
        } else {
            None
        }
        .or_else(|| {
            all.iter().find(|id| {
                !state.picked_set.contains(*id)
                    && !is_noise_model(id)
                    && !is_small_model_name(id)
                    && !state.seen_families.contains(&model_family(provider_id, id))
            })
        });
        if let Some(id) = flagship {
            state.push(id, true);
        }
    }

    // 3. Fast model for quick or bulk turns.
    if state.picked.len() < cap {
        let fast = info
            .as_ref()
            .map(|i| i.fast_model)
            .filter(|id| all.iter().any(|m| m == id) && !state.picked_set.contains(*id))
            .map(str::to_owned)
            .or_else(|| {
                all.iter()
                    .find(|id| {
                        !state.picked_set.contains(*id)
                            && !is_noise_model(id)
                            && is_small_model_name(id)
                            && !state.seen_families.contains(&model_family(provider_id, id))
                    })
                    .cloned()
            });
        if let Some(id) = fast {
            state.push(&id, true);
        }
    }

    // 4. Fill remaining slots with unseen clean families (for OpenRouter, spread across major vendors).
    if state.is_openrouter && state.picked.len() < cap {
        for id in all {
            if state.picked.len() >= cap {
                break;
            }
            let vendor = openrouter_vendor(id);
            if !state.picked_set.contains(id)
                && is_preferred_openrouter_vendor(id)
                && !is_noise_model(id)
                && !state.seen_vendors.contains(vendor)
                && !state.seen_families.contains(&model_family(provider_id, id))
            {
                state.push(id, true);
            }
        }
    }

    for id in all {
        if state.picked.len() >= cap {
            break;
        }
        if !state.picked_set.contains(id)
            && !is_noise_model(id)
            && !state.seen_families.contains(&model_family(provider_id, id))
        {
            state.push(id, true);
        }
    }

    // 5. Ensure providers with <= 2 distinct families still show up to 3 clean options.
    let min_target = all.len().min(3);
    for id in all {
        if state.picked.len() >= min_target {
            break;
        }
        if !state.picked_set.contains(id) && !is_noise_model(id) {
            state.push(id, false);
        }
    }
    for id in all {
        if state.picked.len() >= min_target {
            break;
        }
        if !state.picked_set.contains(id) {
            state.push(id, false);
        }
    }

    state.picked
}

fn role_for(provider_id: &str, id: &str, flagship_id: Option<&str>) -> ModelRole {
    let info = provider::provider_info(base_provider_id(provider_id));
    if info.as_ref().is_some_and(|i| i.fast_model == id) || is_small_model_name(id) {
        ModelRole::Fast
    } else if info.as_ref().is_some_and(|i| i.default_model == id) {
        ModelRole::Balanced
    } else if flagship_id == Some(id) {
        ModelRole::Flagship
    } else {
        ModelRole::General
    }
}

fn effort_summary(provider: &str, model: &str) -> Option<&'static str> {
    let levels = available_efforts(provider, model);
    match (levels.first(), levels.last(), levels.len()) {
        (_, _, 0) => None,
        (Some(only), _, 1) => Some(only.as_str()),
        (Some(Effort::Low), Some(Effort::High), _) => Some("low..high"),
        (Some(Effort::Low), Some(Effort::XHigh), _) => Some("low..xhigh"),
        (Some(Effort::Low), Some(Effort::Max), _) => Some("low..max"),
        (Some(Effort::Low), Some(Effort::Medium), _) => Some("low..med"),
        (Some(Effort::Medium), Some(Effort::High), _) => Some("med..high"),
        (Some(Effort::Medium), Some(Effort::XHigh), _) => Some("med..xhigh"),
        (Some(Effort::Medium), Some(Effort::Max), _) => Some("med..max"),
        (Some(Effort::High), Some(Effort::XHigh), _) => Some("high..xhigh"),
        (Some(Effort::High), Some(Effort::Max), _) => Some("high..max"),
        (Some(Effort::XHigh), Some(Effort::Max), _) => Some("xhigh..max"),
        _ => None,
    }
}

fn fuzzy_subsequence_score(haystack: &str, needle: &str) -> Option<i32> {
    let mut h_bytes = haystack.bytes().enumerate();
    let mut first = None;
    let mut prev = 0usize;
    let mut consecutive = 0i32;
    for nb in needle.bytes() {
        let (pos, _) = h_bytes.find(|&(_, hb)| hb == nb)?;
        if first.is_some() {
            if pos == prev + 1 {
                consecutive += 1;
            }
        } else {
            first = Some(pos);
        }
        prev = pos;
    }
    let span = prev.saturating_sub(first.unwrap_or(0)) as i32;
    Some(120 + consecutive * 25 - span.min(80))
}

fn token_match_score(id_lc: &str, token: &str) -> Option<i32> {
    if id_lc == token {
        return Some(1000);
    }
    if id_lc
        .split_once('/')
        .is_some_and(|(_, slug)| slug == token)
    {
        return Some(900);
    }
    if id_lc.starts_with(token) {
        return Some(650);
    }
    if id_lc
        .split_once('/')
        .is_some_and(|(_, slug)| slug.starts_with(token))
    {
        return Some(550);
    }
    if id_lc.contains(&format!("-{token}"))
        || id_lc.contains(&format!("/{token}"))
        || id_lc.contains(&format!("_{token}"))
        || id_lc.contains(&format!(".{token}"))
        || id_lc.contains(&format!(":{token}"))
    {
        return Some(450);
    }
    if id_lc.contains(token) {
        return Some(300);
    }
    fuzzy_subsequence_score(id_lc, token)
}

pub fn filter_and_rank<'a>(items: &'a [ModelItem], query: &str) -> Vec<&'a ModelItem> {
    let trimmed = query.trim().to_ascii_lowercase();
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.is_empty() {
        return items.iter().collect();
    }
    let mut scored = Vec::new();
    for item in items {
        let id_lc = item.id.to_ascii_lowercase();
        let mut total_score = 0i32;
        let mut matched_all = true;
        for token in &tokens {
            if let Some(score) = token_match_score(&id_lc, token) {
                total_score += score;
            } else {
                matched_all = false;
                break;
            }
        }
        if !matched_all {
            continue;
        }
        if item.active {
            total_score += 80;
        }
        if item.favorite {
            total_score += 60;
        }
        if item.recent {
            total_score += 40;
        }
        if item.curated {
            total_score += 25;
        }
        if is_noise_model(&item.id) {
            total_score -= 50;
        }
        scored.push((total_score, item));
    }
    scored.sort_by(|(a, _), (b, _)| b.cmp(a));
    scored.into_iter().map(|(_, item)| item).collect()
}

fn raw_models_for(catalog: &airlock::catalog::Catalog, id: &str, providers: &[String]) -> Vec<String> {
    let mut models = match subscription_of_spec(id) {
        Some(vendor) => catalog.subscription_models(vendor),
        None => catalog.models(id).to_vec(),
    };
    if let Some((_, selected)) = providers
        .iter()
        .find(|spec| split(spec).0 == id)
        .map(|spec| split(spec))
    {
        if !selected.is_empty() && selected != "default" && !models.iter().any(|m| m == selected) {
            models.insert(0, selected.to_owned());
        }
    }
    models
}

fn tab_label(id: &str, all_ids: &BTreeSet<String>) -> String {
    match id {
        "sub:claude" => {
            if all_ids.contains("anthropic") {
                "Claude (Plan)".into()
            } else {
                "Claude".into()
            }
        }
        "anthropic" => {
            if all_ids.contains("sub:claude") {
                "Anthropic (API)".into()
            } else {
                "Anthropic".into()
            }
        }
        "sub:codex" => {
            if all_ids.contains("openai") {
                "Codex (Plan)".into()
            } else {
                "Codex".into()
            }
        }
        "openai" => {
            if all_ids.contains("sub:codex") {
                "OpenAI (API)".into()
            } else {
                "OpenAI".into()
            }
        }
        "sub:gemini" => {
            if all_ids.contains("gemini") {
                "Gemini (Plan)".into()
            } else {
                "Gemini".into()
            }
        }
        "gemini" => {
            if all_ids.contains("sub:gemini") {
                "Gemini (API)".into()
            } else {
                "Gemini".into()
            }
        }
        "openrouter" => "OpenRouter".into(),
        "grok" => "Grok".into(),
        "glm" => "GLM".into(),
        "minimax" => "MiniMax".into(),
        "copilot" => "Copilot".into(),
        _ => id.to_owned(),
    }
}

fn build_provider_tab(
    catalog: &airlock::catalog::Catalog,
    id: &str,
    label: String,
    active_model: Option<&str>,
    providers: &[String],
    prefs: &ModelPrefs,
) -> ProviderTab {
    let raw = raw_models_for(catalog, id, providers);
    let curated_ids = curated_ids_for(id, active_model, &raw, prefs);
    let curated_set: BTreeSet<&str> = curated_ids.iter().map(String::as_str).collect();
    let fav_set: BTreeSet<&str> = prefs
        .favorites
        .get(id)
        .map(|v| v.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let recent_set: BTreeSet<&str> = prefs
        .recent
        .get(id)
        .map(|v| v.iter().map(String::as_str).collect())
        .unwrap_or_default();

    let flagship_id = raw
        .iter()
        .find(|m| !is_noise_model(m) && !is_small_model_name(m))
        .map(String::as_str);
    let base_id = base_provider_id(id);

    let make_item = |model_id: String, curated: bool| {
        let win = catalog.context_window(base_id, &model_id);
        let context_k = (win != airlock::context::DEFAULT_WINDOW).then_some(win / 1000);
        let effort_summary = effort_summary(id, &model_id);
        let active = active_model == Some(model_id.as_str());
        let favorite = fav_set.contains(model_id.as_str());
        let recent = recent_set.contains(model_id.as_str());
        let role = role_for(id, &model_id, flagship_id);
        ModelItem {
            id: model_id,
            role,
            active,
            favorite,
            recent,
            curated,
            context_k,
            effort_summary,
        }
    };

    let mut items = Vec::with_capacity(raw.len());
    for model_id in &curated_ids {
        items.push(make_item(model_id.clone(), true));
    }
    for model_id in &raw {
        if !curated_set.contains(model_id.as_str()) {
            items.push(make_item(model_id.clone(), false));
        }
    }

    ProviderTab {
        id: id.to_owned(),
        label,
        is_subscription: subscription_of_spec(id).is_some(),
        curated_count: curated_ids.len(),
        total_count: items.len(),
        items,
    }
}

pub fn configured_providers(providers: &[String], vault: &Vault) -> Vec<ProviderTab> {
    let prefs = ModelPrefs::load(vault);
    let active_pair = active(providers, vault);
    let mut ids = Vec::new();
    let mut seen = BTreeSet::new();
    fn push_pid(ids: &mut Vec<String>, seen: &mut BTreeSet<String>, id: &str) {
        if valid_provider_id(id) && seen.insert(id.to_owned()) {
            ids.push(id.to_owned());
        }
    }

    if let Some((active_id, _)) = &active_pair {
        push_pid(&mut ids, &mut seen, active_id);
    }
    for spec in providers {
        let pid = split(spec).0;
        let ready = subscription_of_spec(pid)
            .is_some_and(|vendor| vendor.executable().is_some())
            || provider_configured(vault, pid);
        if ready {
            push_pid(&mut ids, &mut seen, pid);
        }
    }
    for pid in &prefs.connected {
        let ready = if let Some(vendor) = subscription_of_spec(pid) {
            vendor.executable().is_some()
        } else {
            provider_configured(vault, pid)
        };
        if ready {
            push_pid(&mut ids, &mut seen, pid);
        }
    }
    if vault.uses_host_state() {
        for &vendor in crate::VENDORS {
            let id = format!("sub:{}", vendor.id());
            if !seen.contains(&id) && vendor.is_signed_in() {
                push_pid(&mut ids, &mut seen, &id);
            }
        }
    }
    for info in provider::catalogue() {
        if provider_configured(vault, info.id) {
            push_pid(&mut ids, &mut seen, info.id);
        }
    }

    let catalog = airlock::catalog::Catalog::load();
    ids.iter()
        .map(|id| {
            let active_model = active_pair
                .as_ref()
                .filter(|(aid, _)| aid == id)
                .map(|(_, m)| m.as_str());
            let label = tab_label(id, &seen);
            build_provider_tab(&catalog, id, label, active_model, providers, &prefs)
        })
        .collect()
}

/// Curated model IDs for the active provider. Resolve the selected login
/// separately so filtering or accepting a row cannot switch the billing method.
pub fn choices(providers: &[String], vault: &Vault) -> Vec<String> {
    let Some((id, active_model)) = active(providers, vault) else {
        return Vec::new();
    };
    let catalog = airlock::catalog::Catalog::load();
    let prefs = ModelPrefs::load(vault);
    let raw = raw_models_for(&catalog, &id, providers);
    curated_ids_for(&id, Some(active_model.as_str()), &raw, &prefs)
}

/// Full list of model IDs for the active provider, ordered curated-first.
pub fn all_choices(providers: &[String], vault: &Vault) -> Vec<String> {
    let Some((id, active_model)) = active(providers, vault) else {
        return Vec::new();
    };
    let catalog = airlock::catalog::Catalog::load();
    let prefs = ModelPrefs::load(vault);
    let raw = raw_models_for(&catalog, &id, providers);
    let mut list = curated_ids_for(&id, Some(active_model.as_str()), &raw, &prefs);
    let seen: BTreeSet<String> = list.iter().cloned().collect();
    for model in raw {
        if !seen.contains(&model) {
            list.push(model);
        }
    }
    list
}

fn all_choices_for(id: &str, providers: &[String]) -> Vec<String> {
    let catalog = airlock::catalog::Catalog::load();
    raw_models_for(&catalog, id, providers)
}

pub fn print(providers: &[String], vault: &Vault, all: bool, full: bool) {
    if all {
        let catalog = airlock::catalog::Catalog::load();
        outln!("{:<30} Provider", "Model");
        for info in provider::catalogue() {
            for model in catalog.models(info.id) {
                outln!("{model:<30} {}", info.id);
            }
        }
        return;
    }
    let models = if full {
        all_choices(providers, vault)
    } else {
        choices(providers, vault)
    };
    if models.is_empty() {
        outln!("Choose a provider with airlock login or /login first.");
        return;
    }
    if !std::io::stdout().is_terminal() {
        for model in models {
            outln!("{model}");
        }
        return;
    }
    let tabs = configured_providers(providers, vault);
    if let Some(tab) = tabs.first() {
        let count = if full {
            tab.items.len()
        } else {
            tab.curated_count
        };
        for item in tab.items.iter().take(count) {
            let mut tags = Vec::new();
            if item.active {
                tags.push("active");
            }
            if item.favorite {
                tags.push("★");
            }
            if item.recent && !item.active {
                tags.push("recent");
            }
            let role = item.role.label();
            if !role.is_empty() {
                tags.push(role);
            }
            if let Some(effort) = item.effort_summary {
                tags.push(effort);
            }
            if tags.is_empty() {
                outln!("  {}", item.id);
            } else {
                outln!("  {:<28} {}", item.id, tags.join(" · "));
            }
        }
        if !full && tab.total_count > tab.curated_count {
            let hidden = tab.total_count - tab.curated_count;
            outln!("  +{hidden} more models — run airlock models --full or /models all");
        }
        if tabs.len() > 1 {
            let other: Vec<&str> = tabs.iter().map(|t| t.id.as_str()).collect();
            outln!("  Configured providers: {}", other.join(", "));
        }
    } else {
        for model in models {
            outln!("{model}");
        }
    }
}

pub fn select(input: &str, providers: &[String], vault: &Vault) -> anyhow::Result<String> {
    let candidate = if input.starts_with("sub:")
        || provider::provider_info(split(input).0).is_some()
    {
        input.to_owned()
    } else {
        let (provider, _) = active(providers, vault)
            .ok_or_else(|| anyhow::anyhow!("Choose a provider with /login first."))?;
        let alias =
            provider == "sub:claude" && matches!(input, "opus" | "sonnet" | "haiku" | "fable");
        anyhow::ensure!(
            alias
                || all_choices_for(&provider, providers)
                    .iter()
                    .any(|model| model == input),
            "Unknown model {input}. Use /models to choose a model or /login to change providers."
        );
        format!("{provider}:{input}")
    };
    let (id, model) = split(&candidate);
    anyhow::ensure!(
        !model.is_empty(),
        "Use /login to select a provider and /models to choose a model."
    );
    if let Some(cli) = subscription_of_spec(&candidate) {
        anyhow::ensure!(cli.executable().is_some(), "{}", cli.install_hint());
        return Ok(candidate);
    }
    anyhow::ensure!(
        provider::provider_info(id).is_some(),
        "Unknown provider {id}. Use /login."
    );
    anyhow::ensure!(
        provider_configured(vault, id),
        "Sign in with /login {id} before selecting a model."
    );
    if let Some(base) = provider::split_spec(&candidate).2 {
        airlock::security::validate_service_url(base).map_err(|e| anyhow::anyhow!(e))?;
    }
    // Switching models on an existing compatible endpoint must not redirect
    // its key or prompts to the provider's public service.
    if provider::split_spec(&candidate).2.is_none() {
        if let Some(base) = providers
            .iter()
            .find(|s| split(s).0 == id)
            .and_then(|s| provider::split_spec(s).2)
        {
            return Ok(format!("{id}:{model}:{base}"));
        }
    }
    Ok(candidate)
}

/// Return the provider and model without exposing custom URLs or credentials.
pub fn active(providers: &[String], vault: &Vault) -> Option<(String, String)> {
    if let Some(vendor) = super::subscription_for(providers) {
        let model = providers
            .first()
            .and_then(|spec| subscription_model(spec))
            .unwrap_or("default");
        return Some((format!("sub:{}", vendor.id()), model.into()));
    }
    let (info, model) = if let Some(spec) = providers.first() {
        let (id, model) = split(spec);
        (provider::provider_info(id)?, model)
    } else {
        (
            provider::catalogue()
                .into_iter()
                .find(|info| provider_configured(vault, info.id))?,
            "",
        )
    };
    Some((
        info.id.into(),
        if model.is_empty() {
            info.default_model
        } else {
            model
        }
        .into(),
    ))
}

/// Used for both the initial status label and the subscription CLI arguments.
/// An unconfigured subscription keeps the CLI's own default.
pub fn automatic_effort(id: &str, profile: &ModelProfile, tier: Option<Tier>) -> Option<Effort> {
    if id.starts_with("sub:") && !profile.effort_configured && tier.is_none() {
        return None;
    }
    let requested = RoutingPolicy::initial_effort(profile.default_effort, tier);
    available_efforts(id, &profile.model)
        .into_iter()
        .rev()
        .find(|level| *level <= requested)
}

pub fn effort_choices(providers: &[String], vault: &Vault) -> Vec<String> {
    let levels = active(providers, vault)
        .map_or_else(Vec::new, |(id, model)| available_efforts(&id, &model));
    std::iter::once("auto")
        .chain(levels.iter().map(|level| level.as_str()))
        .map(str::to_owned)
        .collect()
}

pub fn effort(input: &str, providers: &[String], vault: &Vault) -> anyhow::Result<Option<Effort>> {
    if input == "auto" {
        return Ok(None);
    }
    let level = Effort::parse(input).ok_or_else(|| {
        anyhow::anyhow!("Unknown effort {input}. Use /effort to see the available levels.")
    })?;
    let choices = effort_choices(providers, vault);
    anyhow::ensure!(
        choices.iter().any(|choice| choice == level.as_str()),
        "Effort {input} is unavailable for the selected model. Choose {}.",
        choices.join(", ")
    );
    Ok(Some(level))
}

pub fn reset_unsupported(cfg: &mut super::RunConfig, providers: &[String], vault: &Vault) -> bool {
    if cfg
        .effort
        .is_some_and(|level| effort(level.as_str(), providers, vault).is_err())
    {
        cfg.effort = None;
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curated_shortlists_stay_compact_and_exclude_noise() {
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::new(root.path().to_path_buf());
        let catalog = airlock::catalog::Catalog::load();
        let prefs = ModelPrefs::default();

        for info in provider::catalogue() {
            let raw = catalog.models(info.id);
            let curated = curated_ids_for(info.id, Some(info.default_model), raw, &prefs);
            assert!(
                (3..=MAX_CURATED).contains(&curated.len()),
                "{} curated size {} out of range: {:?}",
                info.id,
                curated.len(),
                curated
            );
            assert!(
                curated.iter().all(|id| !is_noise_model(id)),
                "{} included noise model: {:?}",
                info.id,
                curated
            );
        }

        let claude = choices(&["sub:claude".into()], &vault);
        assert!(claude.contains(&"claude-sonnet-5-5".to_owned()));
        assert!(claude.len() <= MAX_CURATED);
    }

    #[test]
    fn search_ranks_exact_prefix_substring_and_finds_hidden_catalog_models() {
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::new(root.path().to_path_buf());
        vault.store("openrouter", "sk-or-test").unwrap();
        let tabs = configured_providers(&["openrouter".into()], &vault);
        assert!(!tabs.is_empty());
        let tab = &tabs[0];
        assert_eq!(tab.id, "openrouter");
        assert!(tab.curated_count <= MAX_CURATED);
        assert!(tab.total_count > 100);

        let hits = filter_and_rank(&tab.items, "qwen3-coder");
        assert!(!hits.is_empty());
        assert_eq!(hits[0].id, "qwen/qwen3-coder");

        let fuzzy = filter_and_rank(&tab.items, "ds v3.2");
        assert!(fuzzy.iter().any(|item| item.id == "deepseek/deepseek-v3.2"));
    }

    #[test]
    fn configured_providers_discovers_multiple_apis_safely_and_disambiguates_billing() {
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::new(root.path().to_path_buf());
        for pid in ["anthropic", "openai", "gemini", "openrouter"] {
            vault.store(pid, "test-key").unwrap();
        }
        let tabs = configured_providers(&["openai".into()], &vault);
        let ids: Vec<&str> = tabs.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids.first().copied(), Some("openai"));
        for expected in ["openai", "anthropic", "openrouter", "gemini"] {
            assert!(ids.contains(&expected), "missing {expected} in {ids:?}");
        }
        let unique: BTreeSet<&str> = ids.iter().copied().collect();
        assert_eq!(unique.len(), ids.len());

        // An unconfigured subscription never appears automatically even if simulated in prefs
        // when its executable is missing, and disambiguates when active via spec.
        let tabs_with_sub = configured_providers(&["sub:claude".into()], &vault);
        assert_eq!(tabs_with_sub[0].id, "sub:claude");
        assert_eq!(tabs_with_sub[0].label, "Claude (Plan)");
        let anthropic_tab = tabs_with_sub.iter().find(|t| t.id == "anthropic").unwrap();
        assert_eq!(anthropic_tab.label, "Anthropic (API)");
        for tab in &tabs_with_sub {
            assert!(!tab.label.contains("sub:"));
            assert!(!tab.label.to_lowercase().contains("subscription"));
            assert!(!tab.label.to_lowercase().contains("default"));
        }
    }

    #[test]
    fn favorites_and_recent_persist_in_vault_and_pin_to_curated() {
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::new(root.path().to_path_buf());
        vault.store("anthropic", "sk-ant-test").unwrap();
        record_connected(&vault, "anthropic");

        assert!(toggle_favorite(&vault, "anthropic", "claude-haiku-4-5-20251001"));
        record_selection(&vault, "anthropic:claude-opus-4-6");

        let list = choices(&["anthropic".into()], &vault);
        assert!(list.contains(&"claude-haiku-4-5-20251001".to_owned()));
        assert!(list.contains(&"claude-opus-4-6".to_owned()));

        assert!(!toggle_favorite(&vault, "anthropic", "claude-haiku-4-5-20251001"));
        remove_connected(&vault, "anthropic");
        let prefs = ModelPrefs::load(&vault);
        assert!(prefs.connected.is_empty());
        assert!(!prefs.favorites.contains_key("anthropic"));
    }
}
