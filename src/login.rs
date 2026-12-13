//! Login targets are intentionally independent of the local model catalogue.
use super::{models, provider, subscription_of_spec, Vault, Vendor, VENDORS};
use std::io::IsTerminal;

pub fn choices() -> Vec<String> {
    VENDORS
        .iter()
        .map(|v| format!("sub:{}", v.id()))
        .chain(provider::catalogue().iter().map(|p| p.id.to_owned()))
        .collect()
}

pub fn methods(provider: &str) -> Option<[String; 2]> {
    let vendor = match provider {
        "openai" => Vendor::Codex,
        "anthropic" => Vendor::Claude,
        "gemini" => Vendor::Gemini,
        _ => return None,
    };
    Some([format!("sub:{}", vendor.id()), provider.to_owned()])
}

pub fn alias(arg: &str) -> &str {
    match arg {
        "claude" => "sub:claude",
        "codex" | "chatgpt" => "sub:codex",
        "agy" | "google" => "sub:gemini",
        _ => arg,
    }
}

pub fn label(id: &str) -> &'static str {
    subscription_of_spec(id).map_or("API key", Vendor::label)
}

pub fn provider_summary(vault: &Vault) -> Vec<serde_json::Value> {
    let active = vault.active_provider().ok().flatten();
    let subs = VENDORS.iter().map(|cli| {
        let id = format!("sub:{}", cli.id());
        serde_json::json!({
            "id": id,
            "kind": "subscription",
            "label": cli.label(),
            "status": if cli.executable().is_some() { "installed" } else { "not_installed" },
            "active": active.as_deref() == Some(id.as_str()),
        })
    });
    let apis = provider::catalogue().into_iter().map(|p| {
        let status = if std::env::var(p.env_var).is_ok_and(|key| !key.trim().is_empty()) {
            "environment"
        } else {
            match vault.get(p.id) {
                Ok(Some(_)) => "stored",
                Ok(None) => "missing",
                Err(_) => "unavailable",
            }
        };
        serde_json::json!({
            "id": p.id,
            "kind": "api_key",
            "env_var": p.env_var,
            "status": status,
            "active": active.as_deref() == Some(p.id),
        })
    });
    subs.chain(apis).collect()
}

pub fn print(vault: &Vault) {
    outln!("Subscriptions");
    for (i, cli) in VENDORS.iter().enumerate() {
        let state = if cli.executable().is_some() {
            "installed"
        } else {
            "not installed"
        };
        outln!(
            "{:>2}  {:<12} {} · {state}",
            i + 1,
            format!("sub:{}", cli.id()),
            cli.label()
        );
    }
    outln!("\nAPI keys");
    for (i, p) in provider::catalogue().into_iter().enumerate() {
        let state = if std::env::var(p.env_var).is_ok_and(|key| !key.trim().is_empty()) {
            "environment"
        } else {
            match vault.get(p.id) {
                Ok(Some(_)) => "stored",
                Ok(None) => "missing",
                Err(e) => {
                    eprintln!("{}: {e}", p.id);
                    "unavailable"
                }
            }
        };
        outln!("{:>2}  {:<12} {state}", VENDORS.len() + i + 1, p.id);
    }
    if let Ok(Some(active)) = vault.active_provider() {
        outln!("\nDefault provider  {active}");
    }
}

fn pick(options: &[String]) -> anyhow::Result<Option<String>> {
    let Some(answer) =
        airlock::prompt_reply("Choose a number or provider ID (Enter cancels) › ", false)?
    else {
        return Ok(None);
    };
    if answer.is_empty() {
        return Ok(None);
    }
    let choice = if let Ok(n) = answer.parse::<usize>() {
        n.checked_sub(1).and_then(|i| options.get(i))
    } else {
        options.iter().find(|id| id.as_str() == alias(&answer))
    };
    Ok(Some(
        choice
            .ok_or_else(|| anyhow::anyhow!("Select a listed provider."))?
            .clone(),
    ))
}

/// Explicit IDs work in scripts. A terminal also offers both methods when
/// the user names a company that supports API billing and subscriptions.
pub fn choose(vault: &Vault, arg: &str) -> anyhow::Result<Option<String>> {
    let interactive = std::io::stdin().is_terminal();
    if arg.is_empty() {
        print(vault);
        if interactive {
            return pick(&choices());
        }
        outln!("Run airlock login <provider>, e.g. airlock login sub:codex");
        return Ok(None);
    }
    if let (true, Some(options)) = (interactive, methods(arg)) {
        for (i, id) in options.iter().enumerate() {
            outln!(" {}  {:<12} {}", i + 1, id, label(id));
        }
        return pick(&options);
    }
    Ok(Some(
        arg.strip_prefix("api:")
            .unwrap_or_else(|| alias(arg))
            .to_owned(),
    ))
}

pub fn subscription(vault: &Vault, spec: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        models::split(spec).1.is_empty(),
        "Choose a provider in /login and a model in /model."
    );
    let vendor =
        subscription_of_spec(spec).ok_or_else(|| anyhow::anyhow!("Unknown subscription {spec}"))?;
    vendor.login()?;
    vault.select_provider(spec)?;
    models::record_connected(vault, spec);
    Ok(())
}

pub fn connect(vault: &Vault, pid: &str) -> anyhow::Result<()> {
    if pid.starts_with("sub:") {
        subscription(vault, pid)?;
        outln!("Signed in. Airlock will use {pid} by default.");
        return Ok(());
    }
    let info = provider::provider_info(pid)
        .ok_or_else(|| anyhow::anyhow!("unknown provider {pid} — try `airlock providers`"))?;
    let key = match (std::env::var(info.env_var), std::io::stdin().is_terminal()) {
        (Ok(env_key), false) if !env_key.trim().is_empty() => env_key,
        (Ok(env_key), true) if !env_key.trim().is_empty() => {
            let prompt = format!(
                "{} is set in the environment; enter key to store (or Enter to use {}): ",
                info.env_var, info.env_var
            );
            let typed = airlock::prompt_reply(&prompt, true)?
                .ok_or_else(|| anyhow::anyhow!("Login cancelled"))?;
            if typed.trim().is_empty() { env_key } else { typed }
        }
        _ => airlock::prompt_reply(&format!("API key for {pid}: "), true)?
            .ok_or_else(|| anyhow::anyhow!("Login cancelled"))?,
    };
    anyhow::ensure!(
        !key.trim().is_empty() && !key.chars().any(char::is_control),
        "Expected a single-line API key."
    );
    let backend = vault.store(pid, key.trim())?;
    vault.select_provider(pid)?;
    models::record_connected(vault, pid);
    outln!("✓ stored {pid} credential via {backend}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_three_providers_offer_a_subscription_and_a_key() {
        for (name, sub) in [
            ("openai", "sub:codex"),
            ("anthropic", "sub:claude"),
            ("gemini", "sub:gemini"),
        ] {
            assert_eq!(methods(name).unwrap(), [sub, name]);
            assert!(label(sub).contains("subscription"));
            assert_eq!(label(name), "API key");
        }
        assert!(methods("openrouter").is_none());
    }
}
