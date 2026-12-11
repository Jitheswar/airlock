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
                state.complete = true;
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
    usage: Value,
    response: Value,
    text: String,
    blocks: BTreeMap<u64, Value>,
    arguments: BTreeMap<u64, String>,
    parts: Vec<Value>,
}

impl Stream {
    fn accept(&mut self, kind: WireKind, event: Value, on_text: &dyn Fn(&str)) -> TResult<()> {
        if event.get("error").is_some_and(|error| !error.is_null())
            || matches!(
                event["type"].as_str(),
                Some("error" | "response.failed" | "response.incomplete")
            )
        {
            let message = event["error"]["message"]
                .as_str()
                .or_else(|| event["response"]["error"]["message"].as_str())
                .unwrap_or("provider reported an incomplete response");
            return Err(ToolError::retry(
                "provider_stream",
                crate::tools::truncate(message, 300),
            ));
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
                for call in delta["tool_calls"].as_array().into_iter().flatten() {
                    let index = call["index"].as_u64().unwrap_or(0);
                    let block = self
                        .blocks
                        .entry(index)
                        .or_insert_with(|| json!({"function":{}}));
                    if call["id"].is_string() {
                        block["id"] = call["id"].clone();
                    }
                    let function = &call["function"];
                    if function["name"].is_string() {
                        block["function"]["name"] = function["name"].clone();
                    }
                    if let Some(args) = function["arguments"].as_str() {
                        self.arguments.entry(index).or_default().push_str(args);
                    }
                }
                self.complete |= choice["finish_reason"].is_string();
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
                            Some("input_json_delta") => {
                                if let Some(text) = delta["partial_json"].as_str() {
                                    self.arguments.entry(index).or_default().push_str(text);
                                }
                            }
                            _ => {}
                        }
                    }
                    Some("message_delta") => {
                        if let Some(update) = event["usage"].as_object() {
                            self.usage
                                .as_object_mut()
                                .map(|usage| usage.extend(update.clone()))
                                .unwrap_or_else(|| self.usage = event["usage"].clone());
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
                self.complete |= candidate["finishReason"].is_string();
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
                        self.text.push_str(text);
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
        Ok(match kind {
            WireKind::OpenAiCompat => {
                for (index, args) in self.arguments {
                    if let Some(block) = self.blocks.get_mut(&index) {
                        block["function"]["arguments"] = args.into();
                    }
                }
                let calls: Vec<_> = self.blocks.into_values().collect();
                json!({"choices":[{"message":{"content":self.text,"tool_calls":calls}}],"usage":self.usage})
            }
            WireKind::OpenAiResponses => self.response,
            WireKind::Anthropic => {
                for (index, value) in self.arguments {
                    if let Some(block) = self.blocks.get_mut(&index) {
                        if block["type"] == "text" {
                            block["text"] = value.into();
                        } else {
                            block["input"] = serde_json::from_str(&value).map_err(|_| {
                                ToolError::retry(
                                    "provider_stream",
                                    "invalid streamed tool arguments",
                                )
                            })?;
                        }
                    }
                }
                let blocks: Vec<_> = self.blocks.into_values().collect();
                json!({"content":blocks,"usage":self.usage})
            }
            WireKind::Gemini => {
                self.flush_parts();
                json!({"candidates":[{"content":{"parts":self.parts}}],"usageMetadata":self.usage})
            }
        })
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
                json!({"choices":[{"delta":{"content":"reading"}}]}),
                json!({"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"exec","arguments":first}}]}}]}),
                json!({"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":last}}]},"finish_reason":"tool_calls"}]}),
                json!({"choices":[],"usage":{"prompt_tokens":12,"completion_tokens":9}}),
            ],
        );
        assert_eq!(preview, "reading");
        assert_eq!(chat["usage"]["prompt_tokens"], 12);
        let (claude, _) = stream(
            WireKind::Anthropic,
            vec![
                json!({"type":"message_start","message":{"usage":{"input_tokens":12}}}),
                json!({"type":"content_block_start","index":0,"content_block":{"type":"tool_use","name":"exec","id":"a"}}),
                json!({"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":first}}),
                json!({"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":last}}),
                json!({"type":"message_delta","usage":{"output_tokens":9}}),
                json!({"type":"message_stop"}),
            ],
        );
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
                json!({"candidates":[{"content":{"parts":[{"thought":true,"text":"internal"},{"text":"hel"}]}}]}),
                json!({"candidates":[{"content":{"parts":[{"text":"lo"}]},"finishReason":"STOP"}]}),
            ],
        );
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
}
