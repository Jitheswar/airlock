//! The levels Airlock can actually request for each model. An empty slice
//! means the backend controls its own effort and only "auto" is available.
use crate::ir::Effort::{self, High, Low, Max, Medium, XHigh};

const STANDARD: &[Effort] = &[Low, Medium, High];
const EXTENDED: &[Effort] = &[Low, Medium, High, XHigh];
const FULL: &[Effort] = &[Low, Medium, High, XHigh, Max];

/// The picker and the runner must agree, including an explicit empty list
/// in the locally refreshed subscription catalog.
pub fn available(provider: &str, model: &str) -> Vec<Effort> {
    provider
        .strip_prefix("sub:")
        .and_then(crate::bridge::Vendor::from_id)
        .and_then(|vendor| crate::catalog::subscription_efforts(vendor, model))
        .unwrap_or_else(|| levels(provider, model).to_vec())
}

pub fn levels(provider: &str, model: &str) -> &'static [Effort] {
    let model_lc = model.to_ascii_lowercase();
    let model = model_lc.as_str();
    match provider {
        "sub:claude"
            if matches!(
                model,
                "" | "default" | "opus" | "sonnet" | "haiku" | "fable"
            ) =>
        {
            FULL
        }
        "anthropic" | "sub:claude" => {
            let id = model.replace('.', "-");
            if [
                "opus-5",
                "sonnet-5",
                "haiku-5",
                "fable-5",
                "mythos-5",
                "opus-4-7",
                "opus-4-8",
                "sonnet-4-7",
                "claude-5",
                "claude-4-7",
            ]
            .iter()
            .any(|family| id.contains(family))
            {
                FULL
            } else if id.contains("opus-4-6") || id.contains("sonnet-4-6") {
                &[Low, Medium, High, Max]
            } else {
                &[]
            }
        }
        "sub:codex" if matches!(model, "" | "default") => EXTENDED,
        "sub:codex" if model.starts_with("gpt-5.6") => FULL,
        "openai" | "sub:codex" if model.starts_with("gpt-6") => FULL,
        "sub:codex" | "openai" if model.contains("codex") => EXTENDED,
        "openai" | "sub:codex"
            if ["gpt-5", "o1", "o3", "o4"]
                .iter()
                .any(|prefix| model.starts_with(prefix)) =>
        {
            STANDARD
        }
        "gemini" | "sub:gemini"
            if model.starts_with("gemini-4-neon") || model.starts_with("gemini-4-hydrogen") =>
        {
            EXTENDED
        }
        "gemini" | "sub:gemini" if model.starts_with("gemini-3-pro") => &[Low, High],
        "sub:gemini" if matches!(model, "" | "default") => STANDARD,
        "gemini" | "sub:gemini"
            if ["gemini-2.5-", "gemini-3", "gemini-4"]
                .iter()
                .any(|prefix| model.starts_with(prefix)) =>
        {
            STANDARD
        }
        _ => &[],
    }
}

/// Automatic routing and failover may encounter a less capable secondary model.
pub(crate) fn supported(
    provider: &str,
    model: &str,
    requested: Effort,
    fallback: Effort,
) -> Effort {
    let lvls = levels(provider, model);
    if lvls.is_empty() {
        return requested.min(fallback);
    }
    lvls.iter()
        .copied()
        .rev()
        .find(|level| *level <= requested)
        .unwrap_or(lvls[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_specific_options_exclude_unsupported_values() {
        assert_eq!(levels("sub:claude", "opus"), FULL);
        assert_eq!(levels("sub:gemini", "gemini-4-neon-medium"), EXTENDED);
        assert_eq!(levels("sub:codex", "gpt-6.2-sol"), FULL);
        assert!(levels("grok", "grok-4").is_empty());
        assert!(levels("anthropic", "claude-haiku-4-5").is_empty());
        assert_eq!(supported("anthropic", "claude-opus-4-6", XHigh, High), High);
        assert_eq!(
            supported("gemini", "gemini-3-pro-preview", Medium, High),
            Low
        );
    }
}
