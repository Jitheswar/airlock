//! Local model choices. Opening a picker never sends credentials to a model-list endpoint.
use super::{provider, provider_configured, subscription_of_spec, Vault, VENDORS};

pub fn split(spec: &str) -> (&str, &str) {
    if let Some(rest) = spec.strip_prefix("sub:") {
        let id = rest.split(':').next().unwrap_or("");
        let provider = &spec[..4 + id.len()];
        return (
            provider,
            rest.split_once(':').map_or("", |(_, model)| model),
        );
    }
    let mut parts = spec.split(':');
    (parts.next().unwrap_or(""), parts.next().unwrap_or(""))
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
    let mut result = Vec::new();
    for vendor in VENDORS {
        let cli = vendor.id();
        if all || vendor.executable().is_some() {
            result.extend(
                vendor
                    .models()
                    .iter()
                    .map(|model| format!("sub:{cli}:{model}")),
            );
        }
    }
    for info in provider::catalogue() {
        if all || provider_configured(vault, info.id) {
            for model in [info.default_model, info.fast_model] {
                let spec = format!("{}:{model}", info.id);
                if !result.contains(&spec) {
                    result.push(spec);
                }
            }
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
    let candidate = if input.contains(':') || provider::provider_info(input).is_some() {
        input.to_owned()
    } else {
        let options = choices(providers, vault, false);
        let mut matches = options.into_iter().filter(|s| split(s).1 == input);
        let first = matches.next().ok_or_else(|| {
            anyhow::anyhow!("Unknown model {input}. Use /model provider:model or /login.")
        })?;
        anyhow::ensure!(
            matches.next().is_none(),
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
    if candidate.splitn(3, ':').nth(2).is_none() {
        if let Some(base) = providers
            .iter()
            .find(|s| split(s).0 == id)
            .and_then(|s| s.splitn(3, ':').nth(2))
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
