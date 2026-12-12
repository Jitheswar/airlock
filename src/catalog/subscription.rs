//! Only a deliberate refresh may start a CLI. The picker reads local data.
use super::{bounded, safe_id};
use crate::{bridge::Vendor, ir::Effort, provider::Vault};
use anyhow::ensure;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const MAX_MODELS: usize = 128;
const MAX_BYTES: usize = 4 * 1024 * 1024;

#[derive(Deserialize, Serialize)]
pub(super) struct Model {
    pub(super) slug: String,
    // Missing metadata falls back to built-in capabilities. An explicitly
    // empty list means the CLI manages effort for this model.
    levels: Option<Vec<Effort>>,
}

fn codex(bytes: &[u8]) -> Option<Vec<Model>> {
    #[derive(Deserialize)]
    struct Catalog {
        models: Vec<Row>,
    }
    #[derive(Deserialize)]
    struct Row {
        slug: String,
        #[serde(default)]
        visibility: String,
        supported_reasoning_levels: Option<Vec<Level>>,
    }
    #[derive(Deserialize)]
    struct Level {
        effort: String,
    }
    let catalog: Catalog = serde_json::from_slice(bytes).ok()?;
    let mut models = Vec::<Model>::new();
    for row in catalog.models {
        if row.visibility != "list"
            || !safe_id("codex", &row.slug)
            || models.iter().any(|m| m.slug == row.slug)
        {
            continue;
        }
        let levels = row.supported_reasoning_levels.map(|items| {
            let mut levels: Vec<_> = items
                .into_iter()
                .filter_map(|l| Effort::parse(&l.effort))
                .collect();
            levels.sort_unstable();
            levels.dedup();
            levels
        });
        models.push(Model {
            slug: row.slug,
            levels,
        });
        if models.len() == MAX_MODELS {
            break;
        }
    }
    (!models.is_empty()).then_some(models)
}

fn gemini(output: &str) -> Option<Vec<Model>> {
    let mut models = Vec::<Model>::new();
    // agy models prints human-readable rows with an identifier per variant.
    // Ignore descriptions, external providers and multi-agent orchestrators.
    for token in output.split_ascii_whitespace() {
        let id = token.trim_matches(['|', '│', ',', '(', ')', '[', ']', '`', '"']);
        if !id
            .strip_prefix("gemini-")
            .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_digit()))
            || !safe_id("gemini", id)
        {
            continue;
        }
        let (slug, level) = id
            .rsplit_once('-')
            .and_then(|(base, suffix)| Effort::parse(suffix).map(|level| (base, Some(level))))
            .unwrap_or((id, None));
        let model = match models.iter_mut().find(|m| m.slug == slug) {
            Some(model) => model,
            None => {
                if models.len() >= MAX_MODELS {
                    return None;
                }
                models.push(Model {
                    slug: slug.to_owned(),
                    levels: None,
                });
                models.last_mut()?
            }
        };
        if let Some(level) = level {
            let levels = model.levels.get_or_insert_default();
            if !levels.contains(&level) {
                levels.push(level);
                levels.sort_unstable();
            }
        }
    }
    (!models.is_empty()).then_some(models)
}

fn codex_cache() -> Option<PathBuf> {
    std::env::var_os("CODEX_HOME")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::home_dir().map(|p| p.join(".codex")))
        .filter(|p| p.is_absolute())
        .map(|p| p.join("models_cache.json"))
}

fn path(vendor: Vendor) -> PathBuf {
    Vault::default_dir().join(format!("models-{}.json", vendor.id()))
}

fn read(path: &Path, limit: usize) -> Option<Vec<u8>> {
    if !path.is_file() {
        return None;
    }
    bounded(std::fs::File::open(path).ok()?, limit).ok()
}

pub(super) fn load(vendor: Vendor) -> Option<Vec<Model>> {
    if vendor == Vendor::Claude {
        return None;
    }
    let saved = path(vendor);
    let local = || {
        let bytes = read(&saved, 64 * 1024)?;
        let models: Vec<Model> = serde_json::from_slice(&bytes).ok()?;
        (!models.is_empty()
            && models.len() <= MAX_MODELS
            && models.iter().all(|m| safe_id(vendor.id(), &m.slug)))
        .then_some(models)
    };
    if vendor == Vendor::Codex {
        if let Some(cache) = codex_cache() {
            let modified = |p: &Path| std::fs::metadata(p).ok()?.modified().ok();
            let native = || codex(&read(&cache, MAX_BYTES)?);
            // A subsequent refresh by Codex itself should take precedence.
            return if modified(&cache) >= modified(&saved) {
                native().or_else(local)
            } else {
                local().or_else(native)
            };
        }
    }
    local()
}

pub fn subscription_efforts(vendor: Vendor, model: &str) -> Option<Vec<Effort>> {
    if model == "default" {
        return None;
    }
    load(vendor)?.into_iter().find(|m| m.slug == model)?.levels
}

pub fn refresh_subscription(vendor: Vendor) -> anyhow::Result<usize> {
    let output = vendor.list_models(MAX_BYTES)?;
    ensure!(
        output.len() <= MAX_BYTES,
        "Subscription model list exceeded its size limit"
    );
    let models = match vendor {
        Vendor::Gemini => gemini(&output),
        Vendor::Codex => codex(output.as_bytes()),
        Vendor::Claude => None,
    }
    .ok_or_else(|| anyhow::anyhow!("{} returned no recognized models", vendor.binary()))?;
    // Never persist raw output, which may contain instructions or account data.
    crate::kv::atomic_write(&path(vendor), &serde_json::to_vec(&models)?)?;
    Ok(models.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codex_cache_lists_only_safe_visible_subscriptions() {
        let data = serde_json::json!({"models":[
            {"slug":"future-model","visibility":"list"},
            {"slug":"future-model","visibility":"list"},
            {"slug":"hidden","visibility":"hide"},
            {"slug":"--config","visibility":"list"},
            {"slug":"key:other-host","visibility":"list"}
        ]});
        let rows = codex(data.to_string().as_bytes()).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].slug, "future-model");
        assert!(codex(b"{").is_none());
    }

    #[test]
    fn agy_folds_effort_variants_and_ignores_unrelated_tokens() {
        let rows = gemini(
            "Gemini 4 Neon (gemini-4-neon-xhigh)\n│ gemini-4-neon-low │\n\
            gemini-4-neon-low (default)\ngemini-pro-orchestrator claude-opus-5-5-low\n\
            gemini-4-evil:redirect gemini-4-../../file --flag gemini-3.8-flash",
        )
        .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].slug, "gemini-4-neon");
        assert_eq!(rows[0].levels, Some(vec![Effort::Low, Effort::XHigh]));
        assert_eq!(rows[1].slug, "gemini-3.8-flash");
        assert_eq!(rows[1].levels, None);
        assert!(gemini("Please sign in").is_none());
    }
}
