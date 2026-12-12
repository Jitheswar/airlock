//! Local model choices. Opening a picker never sends credentials to a model-list endpoint.
use super::{provider, provider_configured, subscription_of_spec, Vault, Vendor, VENDORS};
use airlock::ir::Effort;
use airlock::profiles::ModelProfile;
use airlock::routing::{RoutingPolicy, Tier};

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum Refresh {
    Public,
    Codex,
    Gemini,
}

impl Refresh {
    pub fn source(self) -> &'static str {
        match self {
            Self::Public => "Models.dev",
            Self::Codex => "Codex CLI",
            Self::Gemini => "Antigravity CLI",
        }
    }

    pub fn run(self) -> anyhow::Result<String> {
        use airlock::catalog::{refresh_subscription, Catalog};
        let count = match self {
            Self::Public => Catalog::refresh(),
            Self::Codex => refresh_subscription(Vendor::Codex),
            Self::Gemini => refresh_subscription(Vendor::Gemini),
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

pub fn choices(providers: &[String], vault: &Vault, all: bool) -> Vec<String> {
    let active = providers.first().map(|s| split(s));
    let catalog = airlock::catalog::Catalog::load();
    let mut result = Vec::new();
    for vendor in VENDORS {
        let cli = vendor.id();
        if all || vendor.executable().is_some() {
            result.extend(
                catalog
                    .subscription_models(*vendor)
                    .into_iter()
                    .map(|model| format!("sub:{cli}:{model}")),
            );
        }
    }
    for info in provider::catalogue() {
        if all || provider_configured(vault, info.id) {
            result.extend(
                catalog
                    .models(info.id)
                    .iter()
                    .map(|model| format!("{}:{model}", info.id)),
            );
        }
    }
    if let Some((id, model)) = active {
        if !model.is_empty() && result.iter().any(|spec| split(spec).0 == id) {
            let current = format!("{id}:{model}");
            result.retain(|s| s != &current);
            result.insert(0, current);
        }
        result.sort_by_key(|spec| split(spec).0 != id);
    }
    result
}

pub fn print(providers: &[String], vault: &Vault, all: bool) {
    let options = choices(providers, vault, all);
    if options.is_empty() {
        outln!("No models configured. Sign in with airlock login or /login.");
        return;
    }
    outln!("{:<30} Provider", "Model");
    for option in options {
        let (provider, model) = split(&option);
        outln!("{model:<30} {provider}");
    }
}

pub fn select(input: &str, providers: &[String], vault: &Vault) -> anyhow::Result<String> {
    let candidate =
        if input.starts_with("sub:") || provider::provider_info(split(input).0).is_some() {
            input.to_owned()
        } else {
            let options = choices(providers, vault, false);
            let mut matches = options.into_iter().filter(|s| split(s).1 == input);
            let first = matches.next().ok_or_else(|| {
                anyhow::anyhow!("Unknown model {input}. Use /model provider:model or /login.")
            })?;
            anyhow::ensure!(
                providers
                    .first()
                    .is_some_and(|active| split(active).0 == split(&first).0)
                    || matches.next().is_none(),
                "Multiple providers have {input}. Use /model provider:{input}."
            );
            first
        };
    let (id, model) = split(&candidate);
    if let Some(cli) = subscription_of_spec(&candidate) {
        anyhow::ensure!(cli.executable().is_some(), "{}", cli.install_hint());
        return Ok(candidate);
    }
    let info = provider::provider_info(id)
        .ok_or_else(|| anyhow::anyhow!("Unknown provider {id}. Use /login."))?;
    anyhow::ensure!(
        provider_configured(vault, id),
        "Sign in with /login {id} before selecting a model."
    );
    // Switching models on an existing compatible endpoint must not redirect
    // its key or prompts to the provider's public service.
    if provider::split_spec(&candidate).2.is_none() {
        if let Some(base) = providers
            .iter()
            .find(|s| split(s).0 == id)
            .and_then(|s| provider::split_spec(s).2)
        {
            return Ok(format!(
                "{id}:{}:{base}",
                if model.is_empty() {
                    info.default_model
                } else {
                    model
                }
            ));
        }
    }
    Ok(candidate)
}

/// Return the provider and model without exposing custom URLs or credentials.
pub fn active(providers: &[String], vault: &Vault) -> Option<(String, String)> {
    if let Some(vendor) = super::subscription_for(providers, vault) {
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

fn available_efforts(id: &str, model: &str) -> Vec<Effort> {
    subscription_of_spec(id)
        .and_then(|vendor| airlock::catalog::subscription_efforts(vendor, model))
        .unwrap_or_else(|| airlock::effort::levels(id, model).to_vec())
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
