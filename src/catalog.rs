//! Public model IDs for local, zero-request pickers. Only an explicit refresh
//! contacts Models.dev. Never import endpoints, auth settings or commands.
use crate::bridge::Vendor;
use crate::provider::{catalogue, Vault};
use anyhow::{ensure, Context};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

const SOURCE: &str = "https://models.dev/api.json";
const MAX_RESPONSE: usize = 16 * 1024 * 1024;
const MAX_CACHE: usize = 512 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(transparent)]
pub struct Catalog(BTreeMap<String, Vec<String>>);

fn source_id(provider: &str) -> &str {
    match provider {
        "gemini" => "google",
        "grok" => "xai",
        "glm" => "zai",
        "copilot" => "github-copilot",
        _ => provider,
    }
}

// IDs can appear in terminal output and in a provider:model:base-url spec.
// A delimiter introduced by a remote catalog must never change the endpoint.
fn safe_id(provider: &str, id: &str) -> bool {
    if id.is_empty() || id.len() > 128 || id.starts_with(['-', '.', '/']) || id.contains("..") {
        return false;
    }
    let base = if provider == "openrouter" {
        id.strip_suffix(":free")
            .or_else(|| id.strip_suffix(":tee"))
            .unwrap_or(id)
    } else {
        id
    };
    !base.is_empty()
        && base.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || b"-._".contains(&b)
                || (provider == "openrouter" && b"/~".contains(&b))
        })
}

fn bounded(mut reader: impl Read, limit: usize) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .by_ref()
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= limit,
        "Model catalog exceeded its size limit"
    );
    Ok(bytes)
}

/// Read just the picker fields. The rest of the CLI cache can include
/// account details, model instructions and feature configuration.
#[derive(Deserialize)]
struct CodexModel {
    slug: String,
    #[serde(default)]
    visibility: String,
    supported_reasoning_levels: Option<Vec<CodexLevel>>,
}

#[derive(Deserialize)]
struct CodexLevel {
    effort: String,
}

impl CodexModel {
    fn efforts(self) -> Option<Vec<crate::ir::Effort>> {
        let mut levels: Vec<_> = self
            .supported_reasoning_levels?
            .into_iter()
            .filter_map(|level| crate::ir::Effort::parse(&level.effort))
            .collect();
        levels.sort_unstable();
        levels.dedup();
        Some(levels)
    }
}

fn codex_home() -> Option<PathBuf> {
    std::env::var_os("CODEX_HOME")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::home_dir().map(|p| p.join(".codex")))
        .filter(|p| p.is_absolute())
}

fn codex_models(home: &Path) -> Option<Vec<CodexModel>> {
    #[derive(Deserialize)]
    struct Cache {
        models: Vec<CodexModel>,
    }
    let file = std::fs::File::open(home.join("models_cache.json")).ok()?;
    let bytes = bounded(file, 4 * 1024 * 1024).ok()?;
    let cache: Cache = serde_json::from_slice(&bytes).ok()?;
    let mut models = Vec::<CodexModel>::new();
    for m in cache.models {
        if m.visibility == "list"
            && safe_id("codex", &m.slug)
            && !models.iter().any(|other| other.slug == m.slug)
        {
            models.push(m);
            if models.len() == 128 {
                break;
            }
        }
    }
    (!models.is_empty()).then_some(models)
}

/// None means this CLI has no metadata for the model. An explicit empty
/// list means no manual level is supported, so only auto is appropriate.
pub fn codex_efforts(model: &str) -> Option<Vec<crate::ir::Effort>> {
    if model == "default" {
        return None;
    }
    codex_models(&codex_home()?)?
        .into_iter()
        .find(|m| m.slug == model)?
        .efforts()
}

impl Catalog {
    pub fn models(&self, id: &str) -> &[String] {
        self.0.get(id).map_or(&[], Vec::as_slice)
    }

    pub fn subscription_models(&self, vendor: Vendor) -> Vec<String> {
        let mut models = Vec::new();
        match vendor {
            Vendor::Claude => {
                models.extend(["sonnet", "opus", "haiku"].map(String::from));
                models.extend(
                    self.models("anthropic")
                        .iter()
                        .filter(|id| id.starts_with("claude-"))
                        .cloned(),
                );
            }
            Vendor::Codex => {
                models.push("default".into());
                if let Some(rows) = codex_home().as_deref().and_then(codex_models) {
                    models.extend(rows.into_iter().map(|m| m.slug));
                } else {
                    models.extend(
                        self.models("openai")
                            .iter()
                            .filter(|id| {
                                (id.starts_with("gpt-6") || id.contains("-codex"))
                                    && !id.ends_with("-healthcare")
                            })
                            .cloned(),
                    );
                }
            }
            Vendor::Gemini => {
                models.push("default".into());
                models.extend(
                    self.models("gemini")
                        .iter()
                        .filter(|id| {
                            matches!(
                                id.as_str(),
                                "gemini-4-neon" | "gemini-4-carbon" | "gemini-4-hydrogen"
                            )
                        })
                        .cloned(),
                );
            }
        }
        models
    }

    fn validate(&self) -> anyhow::Result<()> {
        for info in catalogue() {
            let models = self.models(info.id);
            ensure!(
                !models.is_empty()
                    && models.len() <= 2048
                    && models.iter().all(|id| safe_id(info.id, id)),
                "Invalid or empty model list for {}",
                info.id
            );
        }
        Ok(())
    }

    fn parse(reader: impl Read) -> anyhow::Result<Self> {
        let data: Value = serde_json::from_slice(&bounded(reader, MAX_RESPONSE)?)?;
        let mut map = BTreeMap::new();
        for info in catalogue() {
            let mut entries = Vec::new();
            if let Some(models) = data[source_id(info.id)]["models"].as_object() {
                for (id, meta) in models {
                    if meta["id"] != id.as_str()
                        || !safe_id(info.id, id)
                        || meta["tool_call"] != true
                        || meta["status"] == "deprecated"
                        || !meta["modalities"]["input"]
                            .as_array()
                            .is_some_and(|v| v.iter().any(|s| s == "text"))
                        || !meta["modalities"]["output"]
                            .as_array()
                            .is_some_and(|v| v.len() == 1 && v[0] == "text")
                    {
                        continue;
                    }
                    let date = meta["release_date"].as_str().unwrap_or_default();
                    entries.push((std::cmp::Reverse(date), id));
                }
            }
            entries.sort_unstable();
            map.insert(
                info.id.into(),
                entries.into_iter().map(|(_, id)| id.clone()).collect(),
            );
        }
        let catalog = Self(map);
        catalog.validate()?;
        Ok(catalog)
    }

    fn cache_path() -> PathBuf {
        Vault::default_dir().join("models.json")
    }

    pub fn load() -> Self {
        let cached = std::fs::File::open(Self::cache_path())
            .ok()
            .and_then(|file| bounded(file, MAX_CACHE).ok())
            .and_then(|data| serde_json::from_slice::<Self>(&data).ok())
            .filter(|catalog| catalog.validate().is_ok());
        cached.unwrap_or_else(|| {
            serde_json::from_str(include_str!("../data/models.json"))
                .expect("bundled model catalog")
        })
    }

    fn replace(reader: impl Read, path: &Path) -> anyhow::Result<usize> {
        let catalog = Self::parse(reader)?;
        let mut data = serde_json::to_vec_pretty(&catalog)?;
        data.push(b'\n');
        ensure!(
            data.len() <= MAX_CACHE,
            "Model cache exceeded its size limit"
        );
        crate::kv::atomic_write(path, &data)?;
        Ok(catalog.0.values().map(Vec::len).sum())
    }

    pub fn refresh() -> anyhow::Result<usize> {
        let response = reqwest::blocking::Client::builder()
            .user_agent(concat!("airlock/", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(20))
            .https_only(true)
            .build()?
            .get(SOURCE)
            .send()
            .context("Could not reach Models.dev")?;
        ensure!(
            response.status().is_success(),
            "Models.dev returned {}",
            response.status()
        );
        Self::replace(response, &Self::cache_path())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn codex_cache_lists_only_safe_visible_subscriptions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("models_cache.json");
        assert!(codex_models(dir.path()).is_none());
        let models = json!({"models":[
            {"slug":"future-model","visibility":"list"},
            {"slug":"future-model","visibility":"list"},
            {"slug":"hidden","visibility":"hide"},
            {"slug":"--config","visibility":"list"},
            {"slug":"key:other-host","visibility":"list"}
        ]});
        std::fs::write(&path, models.to_string()).unwrap();
        let rows = codex_models(dir.path()).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].slug, "future-model");
        std::fs::write(&path, "{").unwrap();
        assert!(codex_models(dir.path()).is_none());
    }

    #[test]
    fn bundled_ids_are_valid() {
        let data: Catalog = serde_json::from_str(include_str!("../data/models.json")).unwrap();
        for p in catalogue() {
            for model in [p.default_model, p.fast_model] {
                assert!(
                    data.models(p.id).iter().any(|id| id == model),
                    "Missing {}:{model}",
                    p.id
                );
            }
        }
        data.validate().unwrap();
    }

    #[test]
    fn import_only_safe_tool_models_and_preserve_a_good_cache() {
        let mut data = json!({});
        let model = |id: &str| json!({"id":id,"tool_call":true,"release_date":"2026-01-01","modalities":{"input":["text"],"output":["text"]}});
        for info in catalogue() {
            data[source_id(info.id)] = json!({"models":{"older":model("older")}});
        }
        let list = &mut data["openai"]["models"];
        for id in [
            "newer",
            "retired",
            "no-tools",
            "media",
            "foo:https://elsewhere",
            "bad\nrow",
            "--config",
            "../file",
        ] {
            list[id] = model(id);
        }
        list["newer"]["release_date"] = json!("2026-12-01");
        list["retired"]["status"] = json!("deprecated");
        list["no-tools"]["tool_call"] = json!(false);
        list["media"]["modalities"]["output"] = json!(["image"]);
        data["openrouter"]["models"]["demo/model:free"] = model("demo/model:free");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("models.json");
        Catalog::replace(data.to_string().as_bytes(), &path).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let cached: Catalog = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(cached.models("openai"), ["newer", "older"]);
        assert!(cached
            .models("openrouter")
            .iter()
            .any(|s| s == "demo/model:free"));
        for bad in ["{}", "not JSON"] {
            assert!(Catalog::replace(bad.as_bytes(), &path).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
        assert!(bounded(std::io::repeat(0), 20).is_err());
    }
}
