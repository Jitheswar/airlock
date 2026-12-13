use crate::error::{TResult, ToolError};
use crate::ir::WireKind;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::BufRead;

pub(crate) fn read(
    mut reader: impl BufRead,
    kind: WireKind,
    on_text: &dyn Fn(&str),
) -> TResult<Value> {
    let mut state = Stream::default();
    let mut line = String::new();
    let mut data = String::new();
    loop {
        line.clear();
        let eof = reader
            .read_line(&mut line)
            .map_err(|e| ToolError::retry("provider_stream", e.to_string()))?
            == 0;
        let line = line.trim_end_matches(['\r', '\n']);
        if !eof && !line.is_empty() {
            if let Some(field) = line.strip_prefix("data:") {
                if !data.is_empty() {
                    data.push('\n');
                }
                data.push_str(field.strip_prefix(' ').unwrap_or(field));
            }
            continue;
        }
        if !data.is_empty() {
            if data == "[DONE]" && kind == WireKind::OpenAiCompat {
                if state.blocks.is_empty() && !state.text.is_empty() {
                    state.complete = true;
                }
                break;
            }
            let event = serde_json::from_str(&data)
                .map_err(|e| ToolError::retry("provider_stream", format!("invalid event: {e}")))?;
            data.clear();
            state.accept(kind, event, on_text)?;
            if state.complete && matches!(kind, WireKind::Anthropic | WireKind::OpenAiResponses) {
                break;
            }
        }
        if eof {
            break;
        }
    }
    if !state.complete {
        return Err(ToolError::retry(
            "provider_stream",
            "response ended before completion",
        ));
    }
    state.finish(kind)
}

#[derive(Default)]
struct Stream {
    complete: bool,
    model: Option<String>,
    stop_reason: Option<String>,
    usage: Value,
    response: Value,
    text: String,
    blocks: BTreeMap<u64, Value>,
    arguments: BTreeMap<u64, String>,
    signatures: BTreeMap<u64, String>,
    parts: Vec<Value>,
}

fn stream_error(event: &Value) -> ToolError {
    let err = if event.get("error").is_some_and(|e| !e.is_null()) {
        &event["error"]
    } else {
        &event["response"]["error"]
    };
    let reason = err["type"]
        .as_str()
        .or_else(|| err["code"].as_str())
        .or_else(|| event["response"]["incomplete_details"]["reason"].as_str())
        .unwrap_or("");
    let raw_msg = err["message"]
        .as_str()
        .or_else(|| err.as_str())
        .unwrap_or("provider reported an incomplete response");
    let redacted = crate::security::redact(raw_msg);
    let msg = crate::tools::truncate(&redacted, 300);
    if matches!(
        reason,
        "invalid_request_error"
            | "authentication_error"
            | "permission_error"
            | "not_found_error"
            | "invalid_api_key"
            | "context_length_exceeded"
            | "content_filter"
    ) {
        ToolError::new("provider_stream", msg)
    } else {
        ToolError::retry("provider_stream", msg)
    }
}

impl Stream {
    fn accept(&mut self, kind: WireKind, event: Value, on_text: &dyn Fn(&str)) -> TResult<()> {
        if self.model.is_none() && kind != WireKind::OpenAiResponses {
            let id = match kind {
                WireKind::Anthropic => &event["message"]["model"],
                WireKind::Gemini => &event["modelVersion"],
                _ => &event["model"],
            };
            self.model = id.as_str().filter(|id| id.len() <= 128).map(str::to_owned);
        }
        if event["type"].as_str() == Some("response.incomplete")
            && event["response"].is_object()
            && event["response"]["incomplete_details"]["reason"].as_str() == Some("max_output_tokens")
        {
            self.response = event["response"].clone();
            self.complete = true;
            return Ok(());
        }
        if event.get("error").is_some_and(|error| !error.is_null())
            || matches!(
                event["type"].as_str(),
                Some("error" | "response.failed" | "response.incomplete")
            )
        {
            return Err(stream_error(&event));
        }
        match kind {
            WireKind::OpenAiCompat => {
                if event["usage"].is_object() {
                    self.usage = event["usage"].clone();
                }
                let Some(choice) = event["choices"]
                    .as_array()
                    .and_then(|choices| choices.first())
                else {
                    return Ok(());
                };
                let delta = &choice["delta"];
                if let Some(text) = delta["content"].as_str() {
                    on_text(text);
                    self.text.push_str(text);
                }
                if let Some(refusal) = delta["refusal"].as_str() {
                    on_text(refusal);
                    self.text.push_str(refusal);
                }
                for call in delta["tool_calls"].as_array().into_iter().flatten() {
                    let index = call["index"].as_u64().unwrap_or(0);
                    let block = self
                        .blocks
                        .entry(index)
                        .or_insert_with(|| json!({"function":{}}));
                    if call["id"].as_str().is_some_and(|s| !s.is_empty()) {
                        block["id"] = call["id"].clone();
                    }
                    let function = &call["function"];
                    if function["name"].as_str().is_some_and(|s| !s.is_empty()) {
                        block["function"]["name"] = function["name"].clone();
                    }
                    if let Some(args) = function["arguments"].as_str() {
                        self.arguments.entry(index).or_default().push_str(args);
                    }
                }
                if let Some(reason) = choice["finish_reason"].as_str() {
                    self.stop_reason = Some(reason.to_owned());
                    self.complete = true;
                }
            }
            WireKind::OpenAiResponses => match event["type"].as_str() {
                Some("response.output_text.delta" | "response.refusal.delta") => {
                    if let Some(text) = event["delta"].as_str() {
                        on_text(text);
                    }
                }
                Some("response.completed") => {
                    self.response = event["response"].clone();
                    self.complete = true;
                }
                _ => {}
            },
            WireKind::Anthropic => {
                let index = event["index"].as_u64().unwrap_or(0);
                match event["type"].as_str() {
                    Some("message_start") => self.usage = event["message"]["usage"].clone(),
                    Some("content_block_start") => {
                        let block = &event["content_block"];
                        if block["type"] == "text" {
                            if let Some(text) = block["text"].as_str() {
                                on_text(text);
                            }
                        }
                        self.blocks.insert(index, block.clone());
                    }
                    Some("content_block_delta") => {
                        let delta = &event["delta"];
                        match delta["type"].as_str() {
                            Some("text_delta") => {
                                if let (Some(block), Some(text)) =
                                    (self.blocks.get_mut(&index), delta["text"].as_str())
                                {
                                    self.arguments
                                        .entry(index)
                                        .or_insert_with(|| {
                                            block["text"].as_str().unwrap_or("").to_owned()
                                        })
                                        .push_str(text);
                                    on_text(text);
                                }
                            }
                            Some("thinking_delta") => {
                                if let (Some(block), Some(text)) =
                                    (self.blocks.get_mut(&index), delta["thinking"].as_str())
                                {
                                    self.arguments
                                        .entry(index)
                                        .or_insert_with(|| {
                                            block["thinking"].as_str().unwrap_or("").to_owned()
                                        })
                                        .push_str(text);
                                }
                            }
                            Some("signature_delta") => {
                                if let Some(sig) = delta["signature"].as_str() {
                                    self.signatures.entry(index).or_default().push_str(sig);
                                }
                            }
                            Some("input_json_delta") => {
                                if let Some(text) = delta["partial_json"].as_str() {
                                    self.arguments.entry(index).or_default().push_str(text);
                                }
                            }
                            _ => {}
                        }
                    }
                    Some("message_delta") => {
                        if let Some(reason) = event["delta"]["stop_reason"].as_str() {
                            self.stop_reason = Some(reason.to_owned());
                        }
                        if let Some(update) = event["usage"].as_object() {
                            if let Some(usage) = self.usage.as_object_mut() {
                                for (k, v) in update {
                                    if !v.is_null() {
                                        usage.insert(k.clone(), v.clone());
                                    }
                                }
                            } else {
                                self.usage = event["usage"].clone();
                            }
                        }
                    }
                    Some("message_stop") => self.complete = true,
                    _ => {}
                }
            }
            WireKind::Gemini => {
                if event["usageMetadata"].is_object() {
                    self.usage = event["usageMetadata"].clone();
                }
                let Some(candidate) = event["candidates"]
                    .as_array()
                    .and_then(|items| items.first())
                else {
                    return Ok(());
                };
                if let Some(reason) = candidate["finishReason"].as_str() {
                    self.stop_reason = Some(reason.to_owned());
                    self.complete = true;
                }
                for part in candidate["content"]["parts"]
                    .as_array()
                    .into_iter()
                    .flatten()
                {
                    if part["thought"] == true {
                        continue;
                    }
                    if let Some(text) = part["text"].as_str() {
                        on_text(text);
                        if part.get("thoughtSignature").is_some() {
                            self.flush_parts();
                            self.parts.push(part.clone());
                        } else {
                            self.text.push_str(text);
                        }
                    } else {
                        self.flush_parts();
                        self.parts.push(part.clone());
                    }
                }
            }
        }
        Ok(())
    }

    fn flush_parts(&mut self) {
        if !self.text.is_empty() {
            self.parts
                .push(json!({"text": std::mem::take(&mut self.text)}));
        }
    }

    fn finish(mut self, kind: WireKind) -> TResult<Value> {
        let mut result = match kind {
            WireKind::OpenAiCompat => {
                for (index, args) in self.arguments {
                    if let Some(block) = self.blocks.get_mut(&index) {
                        block["function"]["arguments"] = args.into();
                    }
                }
                let calls: Vec<_> = self.blocks.into_values().collect();
                let mut choice = json!({"message":{"content":self.text,"tool_calls":calls}});
                if let Some(reason) = self.stop_reason {
                    choice["finish_reason"] = reason.into();
                }
                json!({"choices":[choice],"usage":self.usage})
            }
            WireKind::OpenAiResponses => self.response,
            WireKind::Anthropic => {
                for (index, value) in self.arguments {
                    if let Some(block) = self.blocks.get_mut(&index) {
                        match block["type"].as_str() {
                            Some("text") => block["text"] = value.into(),
                            Some("thinking") => block["thinking"] = value.into(),
                            _ => {
                                block["input"] = if value.is_empty() {
                                    json!({})
                                } else {
                                    serde_json::from_str(&value).map_err(|_| {
                                        ToolError::retry(
                                            "provider_stream",
                                            "invalid streamed tool arguments",
                                        )
                                    })?
                                };
                            }
                        }
                    }
                }
                for (index, sig) in self.signatures {
                    if let Some(block) = self.blocks.get_mut(&index) {
                        let existing = block["signature"].as_str().unwrap_or("");
                        block["signature"] = format!("{existing}{sig}").into();
                    }
                }
                let blocks: Vec<_> = self.blocks.into_values().collect();
                let mut out = json!({"content":blocks,"usage":self.usage});
                if let Some(reason) = self.stop_reason {
                    out["stop_reason"] = reason.into();
                }
                out
            }
            WireKind::Gemini => {
                self.flush_parts();
                let mut candidate = json!({"content":{"parts":self.parts}});
                if let Some(reason) = self.stop_reason {
                    candidate["finishReason"] = reason.into();
                }
                json!({"candidates":[candidate],"usageMetadata":self.usage})
            }
        };
        if let Some(model) = self.model {
            result["model"] = model.into();
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{extract_exec_code, parse_response};
    use std::cell::RefCell;

    fn stream(kind: WireKind, events: Vec<Value>) -> (Value, String) {
        let mut wire = String::from(": heartbeat\r\n\r\n");
        for event in events {
            wire.push_str(&format!("data: {event}\r\n\r\n"));
        }
        let preview = RefCell::new(String::new());
        let body = read(wire.as_bytes(), kind, &|text| {
            preview.borrow_mut().push_str(text)
        })
        .unwrap();
        (body, preview.into_inner())
    }

    #[test]
    fn reassemble_fragmented_tool_calls_and_trailing_usage() {
        let args = json!({"code":"text('hello')"}).to_string();
        let (first, last) = args.split_at(5);
        let (chat, preview) = stream(
            WireKind::OpenAiCompat,
            vec![
                json!({"model":"chat-model","choices":[{"delta":{"content":"reading"}}]}),
                json!({"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"exec","arguments":first}}]}}]}),
                json!({"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":last}}]},"finish_reason":"tool_calls"}]}),
                json!({"choices":[],"usage":{"prompt_tokens":12,"completion_tokens":9}}),
            ],
        );
        assert_eq!(preview, "reading");
        assert_eq!(chat["model"], "chat-model");
        assert_eq!(chat["usage"]["prompt_tokens"], 12);
        let (claude, _) = stream(
            WireKind::Anthropic,
            vec![
                json!({"type":"message_start","message":{"model":"claude-model","usage":{"input_tokens":12}}}),
                json!({"type":"content_block_start","index":0,"content_block":{"type":"tool_use","name":"exec","id":"a"}}),
                json!({"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":first}}),
                json!({"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":last}}),
                json!({"type":"message_delta","usage":{"output_tokens":9}}),
                json!({"type":"message_stop"}),
            ],
        );
        assert_eq!(claude["model"], "claude-model");
        assert_eq!(
            claude["usage"],
            json!({"input_tokens":12,"output_tokens":9})
        );
        for (kind, body) in [
            (WireKind::OpenAiCompat, chat),
            (WireKind::Anthropic, claude),
        ] {
            let msg = parse_response(kind, &body).unwrap();
            assert_eq!(
                extract_exec_code(&msg).unwrap().unwrap(),
                ("a".into(), "text('hello')".into())
            );
        }
    }

    #[test]
    fn responses_and_gemini_finish_with_the_visible_answer() {
        let (responses, preview) = stream(
            WireKind::OpenAiResponses,
            vec![
                json!({"type":"response.output_text.delta","delta":"hello"}),
                json!({"type":"response.completed","response":{"output":[{"type":"message","content":[{"text":"hello"}]}]}}),
            ],
        );
        let (gemini, visible) = stream(
            WireKind::Gemini,
            vec![
                json!({"modelVersion":"gemini-model","candidates":[{"content":{"parts":[{"thought":true,"text":"internal"},{"text":"hel"}]}}]}),
                json!({"candidates":[{"content":{"parts":[{"text":"lo"}]},"finishReason":"STOP"}]}),
            ],
        );
        assert_eq!(gemini["model"], "gemini-model");
        for (kind, body, text) in [
            (WireKind::OpenAiResponses, responses, preview),
            (WireKind::Gemini, gemini, visible),
        ] {
            assert_eq!(text, "hello");
            assert_eq!(parse_response(kind, &body).unwrap().text_only(), text);
        }
    }

    #[test]
    fn truncated_or_wrong_protocol_stream_cannot_finish_a_tool_call() {
        let partial = r#"data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","name":"exec","id":"a","input":{"code":"text(1)"}}}

"#;
        for tail in ["", "data: [DONE]\n\n", "data: broken\n\n"] {
            assert!(read(
                format!("{partial}{tail}").as_bytes(),
                WireKind::Anthropic,
                &|_| {}
            )
            .is_err());
        }
    }

    #[test]
    fn anthropic_stream_preserves_usage_thinking_empty_input_and_truncation() {
        let (body, visible) = stream(
            WireKind::Anthropic,
            vec![
                json!({"type":"message_start","message":{"usage":{"input_tokens":42,"cache_read_input_tokens":30}}}),
                json!({"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}),
                json!({"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"step "}}),
                json!({"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"1"}}),
                json!({"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"sig_a"}}),
                json!({"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}),
                json!({"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"hi"}}),
                json!({"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"t1","name":"exec","input":{}}}),
                json!({"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":""}}),
                json!({"type":"message_delta","delta":{"stop_reason":"max_tokens"},"usage":{"input_tokens":null,"cache_read_input_tokens":null,"output_tokens":9}}),
                json!({"type":"message_stop"}),
            ],
        );
        assert_eq!(visible, "hi");
        assert_eq!(body["usage"], json!({"input_tokens":42,"cache_read_input_tokens":30,"output_tokens":9}));
        assert_eq!(body["content"][0]["thinking"], "step 1");
        assert_eq!(body["content"][0]["signature"], "sig_a");
        assert_eq!(body["content"][2]["input"], json!({}));
        assert!(crate::ir::is_truncated(WireKind::Anthropic, &body));
    }

    #[test]
    fn openai_gemini_and_sse_error_edge_cases_are_handled() {
        let (chat, _) = stream(
            WireKind::OpenAiCompat,
            vec![
                json!({"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"exec","arguments":"{\"code\":\"text(1)\"}"}}]}}]}),
                json!({"choices":[{"delta":{"tool_calls":[{"index":0,"id":"","function":{"name":"","arguments":""}}]},"finish_reason":"length"}]}),
            ],
        );
        assert_eq!(chat["choices"][0]["message"]["tool_calls"][0]["id"], "c1");
        assert_eq!(chat["choices"][0]["message"]["tool_calls"][0]["function"]["name"], "exec");
        assert!(crate::ir::is_truncated(WireKind::OpenAiCompat, &chat));

        let partial_call = "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"exec\",\"arguments\":\"{\"}}]}}]}\n\ndata: [DONE]\n\n";
        assert!(read(partial_call.as_bytes(), WireKind::OpenAiCompat, &|_| {}).is_err());

        let (gemini, visible) = stream(
            WireKind::Gemini,
            vec![json!({"candidates":[{"content":{"parts":[{"text":"signed","thoughtSignature":"sig_g"}]},"finishReason":"MAX_TOKENS"}]})],
        );
        assert_eq!(visible, "signed");
        assert_eq!(gemini["candidates"][0]["content"]["parts"][0]["thoughtSignature"], "sig_g");
        assert!(crate::ir::is_truncated(WireKind::Gemini, &gemini));

        let err_sse = "data: {\"type\":\"error\",\"error\":{\"type\":\"invalid_request_error\",\"message\":\"bad key sk-ant-secret1234567890abcd\"}}\n\n";
        let err = read(err_sse.as_bytes(), WireKind::Anthropic, &|_| {}).unwrap_err();
        assert!(!err.retryable);
        assert!(!err.message.contains("sk-ant-secret"), "{err}");
    }
}
