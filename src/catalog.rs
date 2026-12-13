//! Public model IDs and input limits for offline use. Only an explicit refresh
//! contacts Models.dev. Never import endpoints, auth settings or commands.
mod subscription;
pub use subscription::{refresh_subscription, subscription_efforts};

use crate::bridge::Vendor;
use crate::context::DEFAULT_WINDOW;
use crate::provider::{catalogue, Vault};
use anyhow::{ensure, Context};
use reqwest::header::{ACCEPT_ENCODING, CONTENT_ENCODING, ETAG, IF_NONE_MATCH};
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
pub struct Catalog {
    #[serde(rename = "_etag", skip_serializing_if = "Option::is_none")]
    etag: Option<String>,
    // Only exceptions below Airlock's default window need to be stored.
    #[serde(rename = "_windows", default)]
    windows: BTreeMap<String, usize>,
    #[serde(flatten)]
    providers: BTreeMap<String, Vec<String>>,
}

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
pub(crate) fn safe_id(provider: &str, id: &str) -> bool {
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

fn valid_etag(tag: &str) -> bool {
    let value = tag.strip_prefix("W/").unwrap_or(tag);
    value.len() <= 128
        && value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic() && b != b'"'))
}

impl Catalog {
    pub fn context_window(&self, provider: &str, model: &str) -> usize {
        self.windows
            .get(&format!("{provider}:{model}"))
            .copied()
            .unwrap_or(DEFAULT_WINDOW)
    }

    pub fn models(&self, id: &str) -> &[String] {
        self.providers.get(id).map_or(&[], Vec::as_slice)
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
        ensure!(
            self.windows.iter().all(|(key, window)| {
                (4096..DEFAULT_WINDOW).contains(window)
                    && key.split_once(':').is_some_and(|(provider, model)| {
                        self.models(provider).iter().any(|id| id == model)
                    })
            }),
            "Invalid model context limit"
        );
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

    fn parse(bytes: &[u8]) -> anyhow::Result<Self> {
        // Borrow the JSON for each provider. Decode one supported provider
        // at a time so the full catalog never needs an in-memory JSON tree.
        let data: BTreeMap<String, &RawValue> = serde_json::from_slice(bytes)?;
        let mut map = BTreeMap::new();
        let mut windows = BTreeMap::new();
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
                    let limits = &meta["limit"];
                    if let Some(window) = ["context", "input"]
                        .into_iter()
                        .filter_map(|key| limits[key].as_u64())
                        .filter(|n| (4096..DEFAULT_WINDOW as u64).contains(n))
                        .min()
                    {
                        windows.insert(format!("{}:{id}", info.id), window as usize);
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
        let catalog = Self {
            providers: map,
            windows,
            etag: None,
        };
        catalog.validate()?;
        Ok(catalog)
    }

    fn cache_path() -> PathBuf {
        Vault::default_dir().join("models.json")
    }

    fn cached(path: &Path) -> Option<Self> {
        let file = std::fs::File::open(path).ok()?;
        let catalog: Self = serde_json::from_slice(&bounded(file, MAX_CACHE).ok()?).ok()?;
        catalog.validate().ok()?;
        Some(catalog)
    }

    pub fn load() -> Self {
        let bundled = || {
            serde_json::from_str::<Self>(include_str!("../data/models.json"))
                .expect("bundled model catalog")
        };
        let Some(mut cached) = Self::cached(&Self::cache_path()) else {
            return bundled();
        };
        // A previous release may have cached just the picker IDs.
        if cached.windows.is_empty() {
            cached.windows = bundled().windows;
        }
        cached
    }

    fn count(&self) -> usize {
        self.providers.values().map(Vec::len).sum()
    }

    fn replace(bytes: &[u8], etag: Option<String>, path: &Path) -> anyhow::Result<usize> {
        let mut catalog = Self::parse(bytes)?;
        catalog.etag = etag;
        let mut data = serde_json::to_vec_pretty(&catalog)?;
        data.push(b'\n');
        ensure!(
            data.len() <= MAX_CACHE,
            "Model cache exceeded its size limit"
        );
        crate::kv::atomic_write(path, &data)?;
        Ok(catalog.count())
    }

    pub fn refresh() -> anyhow::Result<usize> {
        let client = reqwest::Client::builder()
            .user_agent(concat!("airlock/", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(20))
            .https_only(true)
            .build()?;
        // One timeout for the entire response, including slow, partial reads.
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(Self::fetch(client.get(SOURCE), &Self::cache_path()))
    }

    async fn fetch(request: reqwest::RequestBuilder, path: &Path) -> anyhow::Result<usize> {
        let mut request = request.header(ACCEPT_ENCODING, "gzip");
        let cached = Self::cached(path);
        let conditional = cached.filter(|c| c.etag.as_deref().is_some_and(valid_etag));
        if let Some(tag) = conditional.as_ref().and_then(|c| c.etag.as_deref()) {
            request = request.header(IF_NONE_MATCH, tag);
        }
        let mut response = request.send().await.context("Could not reach Models.dev")?;
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(conditional
                .context("No valid cached model catalog")?
                .count());
        }
        ensure!(
            response.status() == reqwest::StatusCode::OK,
            "Models.dev returned {}",
            response.status()
        );

        let tag = response
            .headers()
            .get(ETAG)
            .and_then(|h| h.to_str().ok())
            .filter(|s| valid_etag(s))
            .map(str::to_owned);
        let compressed = match response.headers().get(CONTENT_ENCODING) {
            None => false,
            Some(v) if v.as_bytes().eq_ignore_ascii_case(b"identity") => false,
            Some(v) if v.as_bytes().eq_ignore_ascii_case(b"gzip") => true,
            _ => anyhow::bail!("Unsupported model catalog encoding"),
        };
        // Limit both the bytes on the wire and the expanded document.
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                chunk.len() <= MAX_RESPONSE - body.len(),
                "Model catalog exceeded its size limit"
            );
            body.extend_from_slice(&chunk);
        }
        if compressed {
            body = bounded(
                flate2::read::MultiGzDecoder::new(body.as_slice()),
                MAX_RESPONSE,
            )?;
        }
        Self::replace(&body, tag, path)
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
    fn conditional_refresh_validates_gzip_and_uses_only_a_healthy_cache() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;

        let mut source = json!({});
        for provider in catalogue() {
            source[source_id(provider.id)] = json!({"models":{"demo":{
                "id":"demo", "tool_call":true, "modalities":{"input":["text"],"output":["text"]}
            }}});
        }
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        serde_json::to_writer(&mut gzip, &source).unwrap();
        let body = gzip.finish().unwrap();
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", server.local_addr().unwrap());
        let worker = std::thread::spawn(move || {
            for i in 0..4 {
                let (mut stream, _) = server.accept().unwrap();
                let request = BufReader::new(&stream)
                    .lines()
                    .map(Result::unwrap)
                    .take_while(|line| !line.is_empty())
                    .collect::<Vec<_>>()
                    .join("\n")
                    .to_ascii_lowercase();
                assert!(request.contains("accept-encoding: gzip"));
                assert_eq!(
                    request.contains("if-none-match: w/\"test\""),
                    matches!(i, 1 | 2)
                );
                let (status, bytes) = match i {
                    1 => ("304 Not Modified", &[][..]),
                    2 => ("200 OK", &body[..body.len() - 4]), // missing checksum trailer
                    _ => ("200 OK", body.as_slice()),
                };
                write!(stream, "HTTP/1.1 {status}\r\nConnection: close\r\nETag: W/\"test\"\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n", bytes.len()).unwrap();
                stream.write_all(bytes).unwrap();
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("models.json");
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let refresh = || runtime.block_on(Catalog::fetch(client.get(&url), &path));
        assert_eq!(refresh().unwrap(), catalogue().len());
        let saved = std::fs::read(&path).unwrap();
        assert_eq!(refresh().unwrap(), catalogue().len());
        assert!(refresh().is_err());
        assert_eq!(std::fs::read(&path).unwrap(), saved);
        std::fs::write(&path, br#"{"_etag":"W/\"test\""}"#).unwrap();
        assert_eq!(refresh().unwrap(), catalogue().len());
        assert_eq!(std::fs::read(&path).unwrap(), saved);
        worker.join().unwrap();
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
        list["newer"]["limit"] = json!({"context":400000,"input":272000});
        list["older"]["limit"] = json!({"context":128000,"input":1});
        list["retired"]["status"] = json!("deprecated");
        list["no-tools"]["tool_call"] = json!(false);
        list["media"]["modalities"]["output"] = json!(["image"]);
        data["openrouter"]["models"]["demo/model:free"] = model("demo/model:free");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("models.json");
        Catalog::replace(data.to_string().as_bytes(), None, &path).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let cached: Catalog = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(cached.models("openai"), ["newer", "older"]);
        assert_eq!(cached.context_window("openai", "newer"), 272_000);
        assert_eq!(cached.context_window("openai", "older"), 128_000);
        assert_eq!(cached.context_window("custom", "older"), DEFAULT_WINDOW);
        assert_eq!(cached.context_window("openai", "retired"), DEFAULT_WINDOW);
        assert!(cached
            .models("openrouter")
            .iter()
            .any(|s| s == "demo/model:free"));
        for bad in ["{}", "not JSON"] {
            assert!(Catalog::replace(bad.as_bytes(), None, &path).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
        assert!(bounded(std::io::repeat(0), 20).is_err());
    }
}
