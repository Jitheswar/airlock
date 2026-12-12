//! Public model IDs for local, zero-request pickers. Only an explicit refresh
//! contacts Models.dev. Never import endpoints, auth settings or commands.
mod subscription;
pub use subscription::{refresh_subscription, subscription_efforts};

use crate::bridge::Vendor;
use crate::provider::{catalogue, Vault};
use anyhow::{ensure, Context};
use serde::{Deserialize, Serialize};
use serde_json::{value::RawValue, Value};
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

impl Catalog {
    pub fn models(&self, id: &str) -> &[String] {
        self.0.get(id).map_or(&[], Vec::as_slice)
    }

    pub fn subscription_models(&self, vendor: Vendor) -> Vec<String> {
        let mut models = Vec::new();
        if let Some(rows) = subscription::load(vendor) {
            return rows.into_iter().map(|m| m.slug).collect();
        }
        match vendor {
            Vendor::Claude => {
                models.extend(
                    self.models("anthropic")
                        .iter()
                        .filter(|id| id.starts_with("claude-"))
                        .cloned(),
                );
            }
            Vendor::Codex => {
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
            Vendor::Gemini => {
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
        // Borrow the JSON for each provider. Decode one supported provider
        // at a time so the full catalog never needs an in-memory JSON tree.
        let bytes = bounded(reader, MAX_RESPONSE)?;
        let data: BTreeMap<String, &RawValue> = serde_json::from_slice(&bytes)?;
        let mut map = BTreeMap::new();
        for info in catalogue() {
            let id = source_id(info.id);
            let provider: Value = serde_json::from_str(
                data.get(id)
                    .with_context(|| format!("Missing model list for {id}"))?
                    .get(),
            )?;
            let mut entries = Vec::new();
            if let Some(models) = provider["models"].as_object() {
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
