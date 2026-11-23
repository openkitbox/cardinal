//! Gemini upstream ↔ IR adapter.
//!
//! Only the upstream direction lives here: requests become Gemini requests and
//! Gemini responses become IR. Native Gemini ingress is byte-preserving
//! passthrough and never calls this module.

use super::ir::{FileSource, ImageSource, IrPart, IrRequest, IrRole, IrStop, IrToolChoice};
use crate::protocol::ProtocolError;
use crate::protocol::usage::UsageCounts;
use serde_json::{Map, Value};

/// Rebuild a Gemini request from the shared IR.
pub fn from_ir(request: &IrRequest, model: &str) -> super::Parsed<Value> {
    let mut dropped = Vec::new();
    if request.prompt_cache_key.is_some() {
        dropped.push("prompt_cache_key");
    }
    if request.parallel_tool_calls.is_some() {
        dropped.push("parallel_tool_calls");
    }
    if request.effort.is_some() {
        dropped.push("reasoning_effort");
    }
    let mut body = Map::new();
    body.insert("model".to_owned(), Value::String(model.to_owned()));
    if let Some(system) = request.folded_system() {
        body.insert(
            "systemInstruction".to_owned(),
            serde_json::json!({"parts": [{"text": system}]}),
        );
    }
    let mut calls = std::collections::HashMap::new();
    let mut contents = Vec::new();
    for message in &request.messages {
        if matches!(message.role, IrRole::System | IrRole::Developer) {
            continue;
        }
        let role = if message.role == IrRole::Assistant {
            "model"
        } else {
            "user"
        };
        let mut parts = Vec::new();
        for part in &message.parts {
            match part {
                IrPart::Text(text) => parts.push(serde_json::json!({"text": text})),
                IrPart::Thinking { text } => {
                    parts.push(serde_json::json!({"text": text, "thought": true}))
                }
                IrPart::Image { media, source } => match source {
                    ImageSource::Base64(data) => parts.push(serde_json::json!({
                        "inlineData": {"mimeType": media, "data": data}
                    })),
                    ImageSource::Url(url) => parts.push(serde_json::json!({
                        "fileData": {"mimeType": media, "fileUri": url}
                    })),
                },
                IrPart::File { media, source } => match source {
                    FileSource::Base64(data) => parts.push(serde_json::json!({
                        "inlineData": {"mimeType": media, "data": data}
                    })),
                    FileSource::Url(url) => parts.push(serde_json::json!({
                        "fileData": {"mimeType": media, "fileUri": url}
                    })),
                },
                IrPart::ToolCall { id, name, args } => {
                    let Some(call_id) = id.as_deref().filter(|id| !id.is_empty()) else {
                        return Err(ProtocolError::ToolPairingUnrepresentable);
                    };
                    if calls.insert(call_id.to_owned(), name.clone()).is_some() {
                        return Err(ProtocolError::ToolPairingUnrepresentable);
                    }
                    let mut call = serde_json::json!({"name": name, "args": args});
                    call["id"] = Value::String(call_id.to_owned());
                    parts.push(serde_json::json!({"functionCall": call}));
                }
                IrPart::ToolResult { call_id, text, .. } => {
                    let Some(name) = calls.get(call_id) else {
                        return Err(ProtocolError::ToolPairingUnrepresentable);
                    };
                    let response = if text.is_empty() {
                        Value::Object(Map::new())
                    } else {
                        Value::String(text.clone())
                    };
                    parts.push(serde_json::json!({"functionResponse": {"id": call_id, "name": name, "response": response}}));
                }
            }
        }
        if !parts.is_empty() {
            contents.push(serde_json::json!({"role": role, "parts": parts}));
        }
    }
    body.insert("contents".to_owned(), Value::Array(contents));
    let mut generation = Map::new();
    if request.ceiling != super::ir::NO_DECLARED_LIMIT {
        generation.insert("maxOutputTokens".to_owned(), Value::from(request.ceiling));
    }
    if let Some(value) = request.temperature {
        generation.insert("temperature".to_owned(), serde_json::json!(value));
    }
    if let Some(value) = request.top_p {
        generation.insert("topP".to_owned(), serde_json::json!(value));
    }
    if let Some(value) = request.top_k {
        generation.insert("topK".to_owned(), Value::from(value));
    }
    if !request.stop.is_empty() {
        generation.insert("stopSequences".to_owned(), serde_json::json!(request.stop));
    }
    if let Some(schema) = &request.structured_output {
        generation.insert(
            "responseMimeType".to_owned(),
            Value::String("application/json".to_owned()),
        );
        generation.insert("responseSchema".to_owned(), structured_schema(schema));
    }
    if !generation.is_empty() {
        body.insert("generationConfig".to_owned(), Value::Object(generation));
    }
    if !request.tools.is_empty() {
        let declarations = request.tools.iter().map(|tool| {
            serde_json::json!({"name": tool.name, "description": tool.description, "parameters": tool.schema})
        }).collect::<Vec<_>>();
        body.insert(
            "tools".to_owned(),
            serde_json::json!([{"functionDeclarations": declarations}]),
        );
        if let Some(choice) = &request.tool_choice {
            let mode = match choice {
                IrToolChoice::Auto => "AUTO",
                IrToolChoice::None => "NONE",
                IrToolChoice::Required | IrToolChoice::Name(_) => "ANY",
            };
            let mut config = serde_json::json!({"mode": mode});
            if let IrToolChoice::Name(name) = choice {
                config["allowedFunctionNames"] = serde_json::json!([name]);
            }
            body.insert(
                "toolConfig".to_owned(),
                serde_json::json!({"functionCallingConfig": config}),
            );
        }
    }
    Ok((Value::Object(body), dedup(dropped)))
}

fn structured_schema(value: &Value) -> Value {
    if value.get("type").and_then(Value::as_str) == Some("json_schema") {
        value
            .get("schema")
            .cloned()
            .unwrap_or_else(|| value.clone())
    } else if value.get("json_schema").is_some() {
        value
            .get("json_schema")
            .and_then(|v| v.get("schema"))
            .cloned()
            .unwrap_or_else(|| value.clone())
    } else {
        value.clone()
    }
}

/// Parse a Gemini response. A candidate finish reason is the terminal proof;
/// missing or unknown reasons are rejected rather than treated as success.
pub fn response_to_ir(
    raw: &[u8],
    _context_window: Option<u64>,
) -> Result<super::ir::IrResponse, ProtocolError> {
    let body: Value =
        serde_json::from_slice(raw).map_err(|_| ProtocolError::InvalidUpstreamResponse)?;
    if body.get("error").is_some_and(|error| !error.is_null())
        || body.pointer("/promptFeedback/blockReason").is_some()
    {
        return Err(ProtocolError::UpstreamError);
    }
    let candidates = body
        .get("candidates")
        .and_then(Value::as_array)
        .ok_or(ProtocolError::InvalidUpstreamResponse)?;
    if candidates.len() != 1 {
        return Err(ProtocolError::InvalidUpstreamResponse);
    }
    let mut content = Vec::new();
    let mut stop = None;
    for candidate in candidates {
        let candidate = candidate
            .as_object()
            .ok_or(ProtocolError::InvalidUpstreamResponse)?;
        if let Some(reason) = candidate.get("finishReason").and_then(Value::as_str) {
            stop = Some(stop_reason(reason)?);
        }
        for part in candidate
            .get("content")
            .and_then(|content| content.get("parts"))
            .and_then(Value::as_array)
            .ok_or(ProtocolError::InvalidUpstreamResponse)?
        {
            parse_response_part(part, &mut content)?;
        }
    }
    let stop = stop.ok_or(ProtocolError::InvalidUpstreamResponse)?;
    Ok(super::ir::IrResponse {
        model: body
            .get("modelVersion")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        content,
        stop,
        usage: body.get("usageMetadata").and_then(usage_counts),
    })
}

fn parse_response_part(part: &Value, content: &mut Vec<IrPart>) -> Result<(), ProtocolError> {
    let object = part
        .as_object()
        .ok_or(ProtocolError::InvalidUpstreamResponse)?;
    if let Some(text) = object.get("text").and_then(Value::as_str) {
        if object.get("thought").and_then(Value::as_bool) == Some(true) {
            content.push(IrPart::Thinking {
                text: text.to_owned(),
            });
        } else if !text.is_empty() {
            content.push(IrPart::Text(text.to_owned()));
        }
        return Ok(());
    }
    if let Some(call) = object.get("functionCall") {
        let call = call
            .as_object()
            .ok_or(ProtocolError::InvalidUpstreamResponse)?;
        content.push(IrPart::ToolCall {
            id: call.get("id").and_then(Value::as_str).map(str::to_owned),
            name: required_string(call, "name")?,
            args: call
                .get("args")
                .cloned()
                .unwrap_or_else(|| Value::Object(Map::new())),
        });
        return Ok(());
    }
    if let Some(data) = object.get("inlineData") {
        let data = data
            .as_object()
            .ok_or(ProtocolError::InvalidUpstreamResponse)?;
        content.push(IrPart::Image {
            media: required_string(data, "mimeType")?,
            source: ImageSource::Base64(required_string(data, "data")?),
        });
        return Ok(());
    }
    if let Some(data) = object.get("fileData") {
        let data = data
            .as_object()
            .ok_or(ProtocolError::InvalidUpstreamResponse)?;
        content.push(IrPart::File {
            media: required_string(data, "mimeType")?,
            source: FileSource::Url(required_string(data, "fileUri")?),
        });
        return Ok(());
    }
    if object.contains_key("functionResponse") {
        return Err(ProtocolError::InvalidUpstreamResponse);
    }
    Err(ProtocolError::InvalidUpstreamResponse)
}

fn stop_reason(reason: &str) -> Result<IrStop, ProtocolError> {
    match reason {
        "STOP" => Ok(IrStop::Stop),
        "MAX_TOKENS" => Ok(IrStop::Length),
        "SAFETY" | "RECITATION" | "BLOCKLIST" | "PROHIBITED_CONTENT" | "SPII" => {
            Ok(IrStop::Other(reason.to_owned()))
        }
        _ => Err(ProtocolError::InvalidUpstreamResponse),
    }
}

fn usage_counts(value: &Value) -> Option<UsageCounts> {
    let input = value.get("promptTokenCount").and_then(Value::as_u64)?;
    let output = value
        .get("candidatesTokenCount")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .saturating_add(
            value
                .get("thoughtsTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        );
    Some(UsageCounts {
        input_tokens: input,
        output_tokens: output,
        cached_input_tokens: value.get("cachedContentTokenCount").and_then(Value::as_u64),
        thought_output_tokens: value.get("thoughtsTokenCount").and_then(Value::as_u64),
        ..Default::default()
    })
}

fn required_string(object: &Map<String, Value>, field: &str) -> Result<String, ProtocolError> {
    object
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or(ProtocolError::InvalidRequest)
}

fn dedup(mut fields: Vec<&'static str>) -> Vec<&'static str> {
    fields.sort_unstable();
    fields.dedup();
    fields
}
