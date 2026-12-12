//! Local model choices. Opening a picker never sends credentials to a model-list endpoint.
use super::{provider, provider_configured, subscription_of_spec, Vault, Vendor};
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

/// A picker contains only model IDs. Resolve the selected login separately
/// so filtering or accepting a row cannot switch the billing method.
pub fn choices(providers: &[String], vault: &Vault) -> Vec<String> {
    let Some((id, _)) = active(providers, vault) else {
        return Vec::new();
    };
    choices_for(&id, providers)
}

fn choices_for(id: &str, providers: &[String]) -> Vec<String> {
    let catalog = airlock::catalog::Catalog::load();
    let mut models = match subscription_of_spec(id) {
        Some(vendor) => catalog.subscription_models(vendor),
        None => catalog.models(id).to_vec(),
    };
    if let Some((_, selected)) = providers.first().map(|spec| split(spec)) {
        if !selected.is_empty() && selected != "default" {
            models.retain(|m| m != selected);
            models.insert(0, selected.to_owned());
        }
    }
    models
}

pub fn print(providers: &[String], vault: &Vault, all: bool) {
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
    let models = choices(providers, vault);
    if models.is_empty() {
        outln!("Choose a provider with airlock login or /login first.");
    }
    for model in models {
        outln!("{model}");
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
                || choices_for(&provider, providers)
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
