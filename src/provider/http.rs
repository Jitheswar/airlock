//! Keep the synchronous runner and bounded decoders. A single I/O worker
//! also drives connection shutdown after cancellation drops a request.
use crate::{ir::WireKind, CancellationToken, TResult, ToolError};
use serde_json::Value;
use std::io::{self, Read};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::runtime::Runtime;

type Reply = (u16, Value, String);
type TextStream<'a> = (WireKind, &'a dyn Fn(&str));

pub trait HttpTransport: Send + Sync {
    fn post_json(&self, url: &str, body: &Value, headers: &[(String, String)]) -> TResult<Reply>;

    fn post_json_with_timeout(
        &self,
        url: &str,
        body: &Value,
        headers: &[(String, String)],
        _: Duration,
    ) -> TResult<Reply> {
        self.post_json(url, body, headers)
    }
    fn post_stream(&self, request: StreamRequest<'_>) -> TResult<Reply> {
        self.post_json_with_timeout(request.url, request.body, request.headers, request.timeout)
    }

    /// Custom transports can honor cancellation during I/O. The chain also
    /// checks before and after each request, including on failover.
    fn post_turn(
        &self,
        url: &str,
        body: &Value,
        headers: &[(String, String)],
        timeout: Duration,
        stream: Option<TextStream<'_>>,
        _cancel: &CancellationToken,
    ) -> TResult<Reply> {
        if let Some((kind, on_text)) = stream {
            self.post_stream(StreamRequest {
                url,
                kind,
                body,
                headers,
                timeout,
                on_text,
            })
        } else {
            self.post_json_with_timeout(url, body, headers, timeout)
        }
    }
}

pub struct StreamRequest<'a> {
    pub url: &'a str,
    pub kind: WireKind,
    pub body: &'a Value,
    pub headers: &'a [(String, String)],
    pub timeout: Duration,
    pub on_text: &'a dyn Fn(&str),
}

const MAX_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;

fn response_too_large() -> ToolError {
    ToolError::new("provider_size", "provider response exceeded 16 MiB")
}

fn parse_429_body(raw: &str) -> Value {
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(map)) => Value::Object(map),
        Ok(Value::Array(mut arr)) if arr.first().is_some_and(Value::is_object) => arr.remove(0),
        _ => Value::Null,
    }
}

fn read_json(status: u16, body: impl Read) -> TResult<(u16, Value, String)> {
    let success = (200..300).contains(&status);
    let limit = if success {
        MAX_RESPONSE_BYTES + 1
    } else if status == 429 {
        16 * 1024
    } else {
        4096
    };
    let mut bytes = Vec::new();
    body.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|_| ToolError::retry("provider_http", "failed to read provider response"))?;
    if !success {
        return Ok((
            status,
            Value::Null,
            String::from_utf8_lossy(&bytes).into_owned(),
        ));
    }
    if bytes.len() as u64 > MAX_RESPONSE_BYTES {
        return Err(response_too_large());
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| ToolError::retry("provider_http", "invalid UTF-8 response"))?;
    let parsed = serde_json::from_str(&text).unwrap_or(Value::Null);
    Ok((status, parsed, text))
}

#[derive(Default)]
pub struct ReqwestTransport {
    local: OnceLock<TResult<reqwest::Client>>,
    remote: OnceLock<TResult<reqwest::Client>>,
    runtime: OnceLock<TResult<Runtime>>,
}

fn http_error(err: reqwest::Error) -> ToolError {
    ToolError::retry("provider_http", err.without_url().to_string())
}

impl ReqwestTransport {
    fn new_runtime() -> TResult<Runtime> {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("airlock-io")
            .enable_all()
            .build()
            .map_err(|error| ToolError::new("provider_http", error.to_string()))
    }

    fn client(&self, local: bool) -> TResult<&reqwest::Client> {
        let cell = if local { &self.local } else { &self.remote };
        cell.get_or_init(|| {
            let builder = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(15))
                .read_timeout(Duration::from_secs(180))
                .tcp_keepalive(Duration::from_secs(30));
            let builder = if local {
                builder
                    .no_proxy()
                    .resolve_to_addrs("localhost", &crate::security::LOCALHOST)
            } else {
                builder.https_only(true)
            };
            builder.build().map_err(http_error)
        })
        .as_ref()
        .map_err(Clone::clone)
    }
}

/// Feed the existing bounded JSON and SSE decoders one HTTP chunk at a time.
struct Body<'a> {
    response: reqwest::Response,
    chunk: bytes::Bytes,
    runtime: &'a Runtime,
    cancel: &'a CancellationToken,
}

impl Read for Body<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use bytes::Buf;
        if buf.is_empty() {
            return Ok(0);
        }
        while self.chunk.is_empty() {
            let next = self
                .runtime
                .block_on(self.cancel.run_until_cancelled(self.response.chunk()))
                .ok_or_else(|| io::Error::other("Turn cancelled"))?
                .map_err(|_| io::Error::other("Failed to read provider response"))?;
            let Some(chunk) = next else { return Ok(0) };
            self.chunk = chunk;
        }
        let n = buf.len().min(self.chunk.len());
        self.chunk.copy_to_slice(&mut buf[..n]);
        Ok(n)
    }
}

impl HttpTransport for ReqwestTransport {
    fn post_json(&self, url: &str, body: &Value, headers: &[(String, String)]) -> TResult<Reply> {
        self.post_json_with_timeout(url, body, headers, Duration::from_secs(600))
    }

    fn post_json_with_timeout(
        &self,
        url: &str,
        body: &Value,
        headers: &[(String, String)],
        timeout: Duration,
    ) -> TResult<Reply> {
        self.post_turn(url, body, headers, timeout, None, &CancellationToken::new())
    }

    fn post_stream(&self, request: StreamRequest<'_>) -> TResult<Reply> {
        self.post_turn(
            request.url,
            request.body,
            request.headers,
            request.timeout,
            Some((request.kind, request.on_text)),
            &CancellationToken::new(),
        )
    }

    fn post_turn(
        &self,
        url: &str,
        body: &Value,
        headers: &[(String, String)],
        timeout: Duration,
        stream: Option<TextStream<'_>>,
        cancel: &CancellationToken,
    ) -> TResult<Reply> {
        if cancel.is_cancelled() {
            return Err(ToolError::cancelled());
        }
        let (parsed_url, local) = crate::security::service_url(url)?;
        let mut target_url = std::borrow::Cow::Borrowed(url);
        let mut body = std::borrow::Cow::Borrowed(body);
        if let Some((kind, _)) = stream {
            if kind == WireKind::Gemini {
                let mut replaced = url.replace(":generateContent", ":streamGenerateContent");
                if !replaced.contains("alt=sse") {
                    replaced.push_str(if replaced.contains('?') { "&alt=sse" } else { "?alt=sse" });
                }
                target_url = replaced.into();
            } else {
                let b = body.to_mut();
                b["stream"] = true.into();
                if kind == WireKind::OpenAiCompat
                    && (local
                        || matches!(
                            parsed_url.host_str(),
                            Some(
                                "api.openai.com"
                                    | "openrouter.ai"
                                    | "api.x.ai"
                                    | "api.z.ai"
                                    | "api.githubcopilot.com"
                            )
                        ))
                {
                    b["stream_options"] = serde_json::json!({"include_usage": true});
                }
            }
        }
        let (url, local) = if matches!(target_url, std::borrow::Cow::Owned(_)) {
            crate::security::service_url(&target_url)?
        } else {
            (parsed_url, local)
        };
        let runtime = self
            .runtime
            .get_or_init(Self::new_runtime)
            .as_ref()
            .map_err(Clone::clone)?;
        let mut req = self.client(local)?.post(url).timeout(timeout);
        for (k, v) in headers {
            req = req.header(k.as_str(), v.as_str());
        }
        let response = runtime
            .block_on(cancel.run_until_cancelled(async { req.json(body.as_ref()).send().await }))
            .ok_or_else(ToolError::cancelled)?
            .map_err(http_error)?;
        if response.status().is_redirection() {
            return Err(ToolError::new(
                "provider_redirect",
                "configure the final provider URL directly",
            ));
        }
        let status = response.status().as_u16();
        let retry_after = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .cloned();
        let sse = response.status().is_success()
            && response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.trim().to_ascii_lowercase().starts_with("text/event-stream"));
        let body = Body {
            response,
            chunk: Default::default(),
            runtime,
            cancel,
        };
        let mut result = if let Some((kind, on_text)) = stream.filter(|_| sse) {
            let mut reader = std::io::BufReader::new(body).take(MAX_RESPONSE_BYTES + 1);
            let parsed = crate::provider_stream::read(&mut reader, kind, on_text);
            if reader.limit() == 0 {
                return Err(response_too_large());
            }
            parsed.map(|parsed| (status, parsed, String::new()))
        } else {
            read_json(status, body)
        };
        if cancel.is_cancelled() {
            return Err(ToolError::cancelled());
        }
        if let Ok((429, fields, raw)) = &mut result {
            *fields = parse_429_body(raw);
            if let Some(delay) = retry_after.as_ref().and_then(|value| value.to_str().ok()) {
                fields["retry_after"] = delay.into();
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bound_json_responses_and_keep_only_an_error_preview() {
        let error = read_json(200, std::io::repeat(b' ')).unwrap_err();
        assert_eq!(error.code, "provider_size");
        let (status, _, raw) = read_json(503, std::io::repeat(b'x')).unwrap();
        assert_eq!((status, raw.len()), (503, 4096));
        let (status429, _, raw429) = read_json(429, std::io::repeat(b'y')).unwrap();
        assert_eq!((status429, raw429.len()), (429, 16 * 1024));
        let gem_429 = parse_429_body(r#"[{"error":{"code":429,"details":[{"retryDelay":"12s"}]}}]"#);
        let limit = crate::usage_limit::http_limit(&gem_429).unwrap();
        assert!(limit.reset_at.is_some());
    }
}
