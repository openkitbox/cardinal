//! `openai_chat` kernel (B §4.2).
//!
//! Preparation validates structure (model, messages, token bounds) and passes
//! every other field through verbatim: whether a field is supported is the
//! upstream's call, and per-upstream refusals are learned and stripped by the
//! relay (gateway `relay::optional`).
//! Observation extracts usage and termination
//! from the upstream wire without rewriting it — the relay forwards the
//! original bytes because the client protocol equals the upstream protocol.

#[cfg(test)]
mod tests;

use super::sse::{Frame, RawFrame};
use super::usage::UsageCounts;
use super::{
    ObservedResponse, Prepared, ProtocolError, ProtocolId, RawValue, StreamEvent, TargetView,
    Terminal,
};
use serde::de;
use serde::ser::{SerializeMap, SerializeSeq};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::BTreeMap;

/// The wire dialect one chat endpoint demands, applied while the body is
/// rendered (never by rewriting the client's parsed tree).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChatDialect {
    /// Prepend a default `system` message when the first message is not one.
    pub system_first: bool,
    /// Send `developer` messages with role `system`.
    pub developer_as_system: bool,
    /// Write the client's `max_completion_tokens` as `max_tokens`.
    pub max_tokens_only: bool,
    /// Write the client's `max_tokens` as `max_completion_tokens`.
    pub max_completion_tokens_only: bool,
    /// Omit sampling and logprob controls for an engaged reasoning request.
    pub omit_reasoning_sampling: bool,
}

impl ChatDialect {
    /// The OpenAI-compatible default: the client's body goes as it came.
    pub const NATIVE: Self = Self {
        system_first: false,
        developer_as_system: false,
        max_tokens_only: false,
        max_completion_tokens_only: false,
        omit_reasoning_sampling: false,
    };

    /// WorkBuddy's chat endpoint (see the module doc of `crate::capabilities::workbuddy`).
    pub const WORKBUDDY: Self = Self {
        system_first: true,
        developer_as_system: true,
        max_tokens_only: true,
        max_completion_tokens_only: false,
        omit_reasoning_sampling: false,
    };
}

/// Borrow-only message serializer for endpoint dialect fixups. It walks the
/// client's existing `Value` tree during wire rendering, without a second parse
/// or a rewritten copy of the messages.
struct DialectMessages<'a> {
    messages: &'a [Value],
    dialect: ChatDialect,
    strip_images: bool,
}

struct DefaultSystemMessage;

impl serde::Serialize for DefaultSystemMessage {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("role", "system")?;
        map.serialize_entry("content", "You are a helpful assistant.")?;
        map.end()
    }
}

struct DialectMessage<'a> {
    message: &'a Value,
    developer_as_system: bool,
    strip_images: bool,
}

impl serde::Serialize for DialectMessage<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Some(object) = self.message.as_object() else {
            return if self.strip_images {
                serde::Serialize::serialize(&super::StripDataUris(self.message), serializer)
            } else {
                serde::Serialize::serialize(self.message, serializer)
            };
        };
        let mut map = serializer.serialize_map(Some(object.len()))?;
        for (key, value) in object {
            if key == "role" && self.developer_as_system && value.as_str() == Some("developer") {
                map.serialize_entry(key, "system")?;
            } else if self.strip_images {
                map.serialize_entry(key, &super::StripDataUris(value))?;
            } else {
                map.serialize_entry(key, value)?;
            }
        }
        map.end()
    }
}

impl serde::Serialize for DialectMessages<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let needs_system = self.dialect.system_first
            && !self.messages.first().is_some_and(|message| {
                message
                    .as_object()
                    .and_then(|object| object.get("role"))
                    .and_then(Value::as_str)
                    == Some("system")
            });
        let extra = usize::from(needs_system);
        let mut sequence = serializer.serialize_seq(Some(self.messages.len() + extra))?;
        if needs_system {
            sequence.serialize_element(&DefaultSystemMessage)?;
        }
        for message in self.messages {
            sequence.serialize_element(&DialectMessage {
                message,
                developer_as_system: self.dialect.developer_as_system,
                strip_images: self.strip_images,
            })?;
        }
        sequence.end()
    }
}

/// Build the upstream request for one attempt.
///
/// The wire is written field-by-field straight from the client's tree — no
/// intermediate `Value`, no deep copy — with only the model overridden and,
/// when streaming, `include_usage` pinned into `stream_options` (appended in
/// the client's own order when the client omitted the field, forced true in
/// place when it sent one). `skip` names top-level fields the wire must not
/// carry (learned refusals, vendor fixups); a skipped `stream_options` also
/// suppresses the pin, which is the old strip-after-prepare result.
pub fn prepare(
    client_body: &Value,
    target: &TargetView<'_>,
    stream: bool,
    skip: &[&str],
    strip_images: bool,
    dialect: ChatDialect,
) -> Result<Prepared, ProtocolError> {
    prepare_with_effort(
        client_body,
        target,
        stream,
        skip,
        strip_images,
        dialect,
        &Value::Null,
    )
}

pub(super) fn prepare_with_effort(
    client_body: &Value,
    target: &TargetView<'_>,
    stream: bool,
    skip: &[&str],
    strip_images: bool,
    dialect: ChatDialect,
    effort: &Value,
) -> Result<Prepared, ProtocolError> {
    validate_request(client_body)?;
    let object = client_body
        .as_object()
        .ok_or(ProtocolError::InvalidRequest)?;
    let url = target.url(stream)?;
    let pin_usage = stream && !skip.contains(&"stream_options");
    let mut out = Vec::with_capacity(4096);
    out.push(b'{');
    let mut first = true;
    for (field, value) in object {
        if skip.contains(&field.as_str()) {
            continue;
        }
        if dialect.omit_reasoning_sampling
            && matches!(
                field.as_str(),
                "temperature" | "top_p" | "logprobs" | "top_logprobs"
            )
        {
            continue;
        }
        if dialect.max_tokens_only
            && field == "max_completion_tokens"
            && object.contains_key("max_tokens")
        {
            continue;
        }
        if dialect.max_completion_tokens_only
            && field == "max_completion_tokens"
            && object.contains_key("max_tokens")
        {
            continue;
        }
        if !first {
            out.push(b',');
        }
        first = false;
        let output_field = if dialect.max_tokens_only && field == "max_completion_tokens" {
            "max_tokens"
        } else if dialect.max_completion_tokens_only && field == "max_tokens" {
            "max_completion_tokens"
        } else {
            field
        };
        super::write_json(&mut out, output_field)?;
        out.push(b':');
        if field == "model" {
            super::write_json(&mut out, target.upstream_model)?;
        } else if field == "stream_options" {
            if stream {
                // The client's object stays in place; include_usage is forced true.
                let options = value.as_object().ok_or(ProtocolError::InvalidRequest)?;
                out.push(b'{');
                let mut inner_first = true;
                let mut forced = false;
                for (key, item) in options {
                    if key == "include_usage" {
                        forced = true;
                    }
                    if !inner_first {
                        out.push(b',');
                    }
                    inner_first = false;
                    super::write_json(&mut out, key)?;
                    out.push(b':');
                    if key == "include_usage" {
                        out.extend_from_slice(b"true");
                    } else {
                        super::write_json_value(&mut out, item, strip_images)?;
                    }
                }
                if !forced {
                    if !inner_first {
                        out.push(b',');
                    }
                    out.extend_from_slice(b"\"include_usage\":true");
                }
                out.push(b'}');
            } else {
                super::write_json_value(&mut out, value, strip_images)?;
            }
        } else if field == "messages" && (dialect.system_first || dialect.developer_as_system) {
            let messages = value.as_array().ok_or(ProtocolError::InvalidRequest)?;
            serde_json::to_writer(
                &mut out,
                &DialectMessages {
                    messages,
                    dialect,
                    strip_images,
                },
            )
            .map_err(|_| ProtocolError::InvalidRequest)?;
        } else {
            super::write_effort_field(&mut out, value, effort.get(field), strip_images)?;
        }
    }
    if pin_usage && !object.contains_key("stream_options") {
        if !first {
            out.push(b',');
        }
        out.extend_from_slice(b"\"stream_options\":{\"include_usage\":true}");
    }
    out.push(b'}');
    let body = bytes::Bytes::from(out);
    Ok(Prepared {
        protocol: ProtocolId::OpenAiChat,
        url: url.to_owned(),
        content_type: "application/json",
        body,
        stream,
        headers: Vec::new(),
        cursor: None,
    })
}

/// Zero-copy passthrough preparation from pre-split top-level `RawValue` fields.
///
/// Only valid when no message-level rewrite is active (`!strip_images`,
/// `!dialect.system_first`, `!dialect.developer_as_system`). Untouched large
/// fields (`messages`, `tools`, etc.) are copied straight from their raw JSON
/// byte slices without materializing a `Value` tree.
pub(crate) fn prepare_raw_with_effort(
    raw_fields: &BTreeMap<String, Box<RawValue>>,
    raw_len: usize,
    target: &TargetView<'_>,
    stream: bool,
    skip: &[&str],
    dialect: ChatDialect,
    effort: &Value,
) -> Result<Prepared, ProtocolError> {
    if dialect.system_first || dialect.developer_as_system {
        return Err(ProtocolError::InvalidRequest);
    }
    validate_raw_request(raw_fields)?;
    let url = target.url(stream)?;
    let pin_usage = stream && !skip.contains(&"stream_options");
    let mut out = Vec::with_capacity(raw_len.saturating_add(64));
    out.push(b'{');
    let mut first = true;
    for (field, raw_value) in raw_fields {
        if should_skip_chat_field(
            field.as_str(),
            skip,
            dialect,
            raw_fields.contains_key("max_tokens"),
        ) {
            continue;
        }
        if !first {
            out.push(b',');
        }
        first = false;
        let output_field = mapped_chat_field(field.as_str(), dialect);
        super::write_json(&mut out, output_field)?;
        out.push(b':');
        if field == "model" {
            super::write_json(&mut out, target.upstream_model)?;
        } else if field == "stream_options" {
            write_raw_stream_options(&mut out, raw_value, stream)?;
        } else if let Some(replacement) = effort.get(field) {
            write_raw_effort_field(&mut out, raw_value, replacement)?;
        } else {
            out.extend_from_slice(raw_value.get().as_bytes());
        }
    }
    if pin_usage && !raw_fields.contains_key("stream_options") {
        if !first {
            out.push(b',');
        }
        out.extend_from_slice(b"\"stream_options\":{\"include_usage\":true}");
    }
    out.push(b'}');
    Ok(Prepared {
        protocol: ProtocolId::OpenAiChat,
        url: url.to_owned(),
        content_type: "application/json",
        body: bytes::Bytes::from(out),
        stream,
        headers: Vec::new(),
        cursor: None,
    })
}

fn should_skip_chat_field(
    field: &str,
    skip: &[&str],
    dialect: ChatDialect,
    has_max_tokens: bool,
) -> bool {
    if skip.contains(&field) {
        return true;
    }
    if dialect.omit_reasoning_sampling
        && matches!(field, "temperature" | "top_p" | "logprobs" | "top_logprobs")
    {
        return true;
    }
    (dialect.max_tokens_only || dialect.max_completion_tokens_only)
        && field == "max_completion_tokens"
        && has_max_tokens
}

fn mapped_chat_field(field: &str, dialect: ChatDialect) -> &str {
    if dialect.max_tokens_only && field == "max_completion_tokens" {
        "max_tokens"
    } else if dialect.max_completion_tokens_only && field == "max_tokens" {
        "max_completion_tokens"
    } else {
        field
    }
}

fn write_raw_stream_options(
    out: &mut Vec<u8>,
    raw_value: &RawValue,
    stream: bool,
) -> Result<(), ProtocolError> {
    if !stream {
        out.extend_from_slice(raw_value.get().as_bytes());
        return Ok(());
    }
    let options: BTreeMap<String, &RawValue> =
        serde_json::from_str(raw_value.get()).map_err(|_| ProtocolError::InvalidRequest)?;
    out.push(b'{');
    let mut inner_first = true;
    let mut forced = false;
    for (key, item) in options {
        if key == "include_usage" {
            forced = true;
        }
        if !inner_first {
            out.push(b',');
        }
        inner_first = false;
        super::write_json(out, &key)?;
        out.push(b':');
        if key == "include_usage" {
            out.extend_from_slice(b"true");
        } else {
            out.extend_from_slice(item.get().as_bytes());
        }
    }
    if !forced {
        if !inner_first {
            out.push(b',');
        }
        out.extend_from_slice(b"\"include_usage\":true");
    }
    out.push(b'}');
    Ok(())
}

fn write_raw_effort_field(
    out: &mut Vec<u8>,
    raw_value: &RawValue,
    replacement: &Value,
) -> Result<(), ProtocolError> {
    let Some(fields) = replacement.as_object() else {
        return super::write_json(out, replacement);
    };
    let object: BTreeMap<String, &RawValue> =
        serde_json::from_str(raw_value.get()).map_err(|_| ProtocolError::InvalidRequest)?;
    out.push(b'{');
    for (index, (key, item)) in object.iter().enumerate() {
        if index != 0 {
            out.push(b',');
        }
        super::write_json(out, key)?;
        out.push(b':');
        match fields.get(key) {
            Some(override_value) => super::write_json(out, override_value)?,
            None => out.extend_from_slice(item.get().as_bytes()),
        }
    }
    out.push(b'}');
    Ok(())
}

fn validate_raw_request(raw_fields: &BTreeMap<String, Box<RawValue>>) -> Result<(), ProtocolError> {
    if !raw_fields
        .get("model")
        .is_some_and(|raw| raw.get().starts_with('"'))
    {
        return Err(ProtocolError::InvalidRequest);
    }
    let has_messages = raw_fields
        .get("messages")
        .and_then(|raw| super::raw_array(raw))
        .is_some_and(|messages| !messages.is_empty());
    if !has_messages {
        return Err(ProtocolError::InvalidRequest);
    }
    let mut parsed_max_tokens: Option<u64> = None;
    let mut parsed_max_completion_tokens: Option<u64> = None;
    for (field, slot) in [
        ("max_tokens", &mut parsed_max_tokens),
        ("max_completion_tokens", &mut parsed_max_completion_tokens),
    ] {
        if let Some(raw) = raw_fields.get(field) {
            let parsed = serde_json::from_str::<u64>(raw.get())
                .ok()
                .filter(|value| *value > 0)
                .ok_or(ProtocolError::InvalidRequest)?;
            *slot = Some(parsed);
        }
    }
    if let (Some(max_tokens), Some(max_completion_tokens)) =
        (parsed_max_tokens, parsed_max_completion_tokens)
        && max_tokens != max_completion_tokens
    {
        return Err(ProtocolError::InvalidRequest);
    }
    Ok(())
}

/// Shared request validation for remote and in-process execution. Structural
/// only: whether a field is supported is the upstream's call — the relay
/// learns and strips per-upstream refusals instead of guessing locally.
pub fn validate_request(client_body: &Value) -> Result<(), ProtocolError> {
    let object = client_body
        .as_object()
        .ok_or(ProtocolError::InvalidRequest)?;
    if object.get("model").and_then(Value::as_str).is_none() {
        return Err(ProtocolError::InvalidRequest);
    }
    match object.get("messages").and_then(Value::as_array) {
        Some(messages) if !messages.is_empty() => {}
        _ => return Err(ProtocolError::InvalidRequest),
    }
    for field in ["max_tokens", "max_completion_tokens"] {
        if let Some(value) = object.get(field)
            && value.as_u64().filter(|value| *value > 0).is_none()
        {
            return Err(ProtocolError::InvalidRequest);
        }
    }
    if let (Some(max_tokens), Some(max_completion_tokens)) = (
        object.get("max_tokens"),
        object.get("max_completion_tokens"),
    ) && max_tokens != max_completion_tokens
    {
        return Err(ProtocolError::InvalidRequest);
    }
    Ok(())
}

/// Observe a non-streaming response.
///
/// Only the observed fields are deserialized, borrowed straight from the wire
/// (`raw_str`/`raw_array`/`raw_value`); the response body itself — choices
/// with their whole message content — is never materialized.
pub fn parse_json(body: &[u8]) -> Result<ObservedResponse, ProtocolError> {
    let obs: ChatObservation =
        serde_json::from_slice(body).map_err(|_| ProtocolError::InvalidUpstreamResponse)?;
    // JSON `null` deserializes to `None` here, so `is_some()` is exactly the
    // old `!error.is_null()` verdict.
    if obs.error.is_some() {
        return Ok(ObservedResponse {
            usage: None,
            terminal: Terminal::Failed,
            upstream_model: None,
        });
    }
    let choices = obs
        .choices
        .as_ref()
        .and_then(|choices| super::raw_array(choices))
        .ok_or(ProtocolError::InvalidUpstreamResponse)?;
    let finish = choices
        .first()
        .and_then(|choice| serde_json::from_str::<ChatChoice>(choice.get()).ok())
        .and_then(|choice| super::raw_str(choice.finish_reason));
    Ok(ObservedResponse {
        usage: obs
            .usage
            .as_ref()
            .and_then(|usage| super::raw_value(usage))
            .as_ref()
            .and_then(usage_counts),
        terminal: terminal_from(finish, true),
        upstream_model: super::raw_str(obs.model).map(str::to_owned),
    })
}

/// The observed fields of a Chat completion response; everything else
/// (the message content above all) is ignored without being materialized.
#[derive(serde::Deserialize)]
struct ChatObservation<'a> {
    #[serde(default, borrow)]
    error: Option<&'a RawValue>,
    #[serde(default, borrow)]
    choices: Option<&'a RawValue>,
    #[serde(default, borrow)]
    usage: Option<&'a RawValue>,
    #[serde(default, borrow)]
    model: Option<&'a RawValue>,
}

/// One choice, observed: only the finish reason. A non-object element reads
/// as an absent reason, exactly like the old `Value::get` probe.
#[derive(serde::Deserialize)]
struct ChatChoice<'a> {
    #[serde(default, borrow)]
    finish_reason: Option<&'a RawValue>,
}

fn usage_from(value: &Value) -> Option<UsageCounts> {
    value.get("usage").and_then(usage_counts)
}

pub(crate) fn usage_counts(usage: &Value) -> Option<UsageCounts> {
    let input = usage.get("prompt_tokens").and_then(Value::as_u64)?;
    let output = usage.get("completion_tokens").and_then(Value::as_u64)?;
    Some(UsageCounts {
        input_tokens: input,
        output_tokens: output,
        calls: 0,
        cached_input_tokens: usage
            .get("prompt_cache_hit_tokens")
            .and_then(Value::as_u64)
            .or_else(|| {
                usage
                    .pointer("/prompt_tokens_details/cached_tokens")
                    .and_then(Value::as_u64)
            }),
        reasoning_output_tokens: usage
            .pointer("/completion_tokens_details/reasoning_tokens")
            .and_then(Value::as_u64)
            .or_else(|| usage.get("reasoning_tokens").and_then(Value::as_u64)),
        reasoning_tokens_included: usage
            .pointer("/completion_tokens_details/reasoning_tokens_included")
            .and_then(Value::as_bool),
        ..Default::default()
    })
}

fn terminal_from(finish: Option<&str>, saw_terminal: bool) -> Terminal {
    match finish {
        Some("length") => Terminal::Incomplete,
        Some(_) => Terminal::Completed,
        None if saw_terminal => Terminal::Completed,
        None => Terminal::Failed,
    }
}

/// Streaming observer: accumulates usage, detects the terminal frame, and
/// marks the first real content (the relay streaming hold's commit signal).
#[derive(Default)]
pub struct StreamDecoder {
    usage: Option<UsageCounts>,
    finish: Option<String>,
    done: bool,
    tool_index: u32,
    saw_payload: bool,
    content_seen: bool,
    /// Upstream chunk identity, captured for synthesized terminal frames on
    /// post-commit truncation (cold path only).
    upstream_id: Option<String>,
    upstream_model: Option<String>,
}

impl StreamDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn usage(&self) -> Option<UsageCounts> {
        self.usage_ref().cloned()
    }

    pub fn usage_ref(&self) -> Option<&UsageCounts> {
        self.usage.as_ref()
    }

    pub fn usage_if_changed(&self, previous: Option<&UsageCounts>) -> Option<UsageCounts> {
        (self.usage.as_ref() != previous)
            .then(|| self.usage_ref().cloned())
            .flatten()
    }

    /// Observe one frame. `[DONE]` is framing, not a payload.
    pub fn observe(&mut self, frame: &Frame) -> Result<Vec<StreamEvent>, ProtocolError> {
        self.observe_raw(frame.data.as_bytes())
    }

    /// Observe one raw SSE payload by bytes — the translated pump's entry
    /// point, with no `String` re-framing hop in between.
    pub fn observe_raw(&mut self, data: &[u8]) -> Result<Vec<StreamEvent>, ProtocolError> {
        let mut events = Vec::new();
        let data = std::str::from_utf8(data)
            .map_err(|_| ProtocolError::InvalidUpstreamResponse)?
            .trim();
        if data.is_empty() {
            return Ok(events);
        }
        if data == "[DONE]" {
            self.done = true;
            return Ok(events);
        }
        let value: Value =
            serde_json::from_str(data).map_err(|_| ProtocolError::InvalidUpstreamResponse)?;
        self.saw_payload = true;
        if value.get("error").is_some_and(|error| !error.is_null()) {
            return Err(ProtocolError::UpstreamError);
        }
        if self.upstream_id.is_none()
            && let Some(id) = value.get("id").and_then(Value::as_str)
        {
            self.upstream_id = Some(id.to_owned());
        }
        if self.upstream_model.is_none()
            && let Some(model) = value.get("model").and_then(Value::as_str)
        {
            self.upstream_model = Some(model.to_owned());
        }
        if let Some(usage) = usage_from(&value) {
            events.push(StreamEvent::Usage(usage.clone()));
            self.usage = Some(usage);
        }
        let Some(choice) = value
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|choices| choices.first())
        else {
            // A usage-only chunk with an empty `choices` array is valid and does not
            // terminate the stream (B §4.2).
            return Ok(events);
        };
        if let Some(delta) = choice.get("delta") {
            if let Some(text) = delta.get("content").and_then(Value::as_str)
                && !text.is_empty()
            {
                self.content_seen = true;
                events.push(StreamEvent::TextDelta(text.to_owned()));
            }
            // Vendors disagree on the thinking-delta field: DeepSeek-style
            // `reasoning_content` versus OpenRouter-style `reasoning`. Both carry
            // the same concept; dropping either one silently hides thinking from
            // translated streaming clients.
            let reasoning = delta
                .get("reasoning_content")
                .and_then(Value::as_str)
                .or_else(|| delta.get("reasoning").and_then(Value::as_str));
            if let Some(reasoning) = reasoning
                && !reasoning.is_empty()
            {
                self.content_seen = true;
                events.push(StreamEvent::ReasoningDelta(reasoning.to_owned()));
            }
            if let Some(tool_calls) = delta.get("tool_calls").and_then(Value::as_array) {
                for call in tool_calls {
                    let index =
                        call.get("index")
                            .and_then(Value::as_u64)
                            .unwrap_or(u64::from(self.tool_index)) as u32;
                    self.tool_index = self.tool_index.max(index);
                    let function = call.get("function");
                    self.content_seen = true;
                    events.push(StreamEvent::ToolCallDelta {
                        index,
                        id: call.get("id").and_then(Value::as_str).map(str::to_owned),
                        name: function
                            .and_then(|function| function.get("name"))
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                        arguments: function
                            .and_then(|function| function.get("arguments"))
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                    });
                }
            }
        }
        if let Some(reason) = choice.get("finish_reason").and_then(Value::as_str) {
            self.finish = Some(reason.to_owned());
            events.push(StreamEvent::Finish {
                reason: reason.to_owned(),
            });
        }
        Ok(events)
    }
    /// Observe a relay frame without materializing unused customer events.
    pub fn observe_for_relay(&mut self, frame: &Frame) -> Result<(), ProtocolError> {
        self.observe_raw_for_relay(frame.data.as_bytes())
    }

    /// Observe a parsed raw SSE frame on the Chat protocol path.
    pub fn observe_raw_frame_for_relay(&mut self, frame: &RawFrame) -> Result<(), ProtocolError> {
        self.observe_raw_for_relay(&frame.data)
    }

    /// Observe a raw Chat SSE payload without materializing customer events
    /// or a `serde_json::Value` DOM.
    pub fn observe_raw_for_relay(&mut self, data: &[u8]) -> Result<(), ProtocolError> {
        let data = std::str::from_utf8(data)
            .map_err(|_| ProtocolError::InvalidUpstreamResponse)?
            .trim();
        if data.is_empty() {
            return Ok(());
        }
        if data == "[DONE]" {
            self.done = true;
            return Ok(());
        }
        let chunk: ChatStreamChunk<'_> =
            serde_json::from_str(data).map_err(|_| ProtocolError::InvalidUpstreamResponse)?;
        self.saw_payload = true;
        if chunk.error.is_some_and(|raw| raw.get() != "null") {
            return Err(ProtocolError::UpstreamError);
        }
        if self.upstream_id.is_none()
            && let Some(id) = chunk.id
        {
            self.upstream_id = Some(id.into_owned());
        }
        if self.upstream_model.is_none()
            && let Some(model) = chunk.model
        {
            self.upstream_model = Some(model.into_owned());
        }
        if let Some(raw_usage) = chunk.usage
            && raw_usage.get() != "null"
            && let Some(usage) = parse_usage_raw(raw_usage)
        {
            self.usage = Some(usage);
        }
        if let Some(choice) = chunk.first_choice {
            if choice.has_content {
                self.content_seen = true;
            }
            if let Some(reason) = choice.finish_reason {
                self.finish = Some(reason.into_owned());
            }
        }
        Ok(())
    }

    /// Terminal verdict. A stream that ends without `[DONE]` or a finish reason
    /// is not a success (B §4.2, §4.7).
    pub fn finish(&self) -> Terminal {
        match self.finish.as_deref() {
            Some("length") => Terminal::Incomplete,
            Some(_) => Terminal::Completed,
            None if self.done && self.saw_payload => Terminal::Completed,
            None => Terminal::Failed,
        }
    }
    pub fn terminal_seen(&self) -> bool {
        self.done && self.finish.is_some()
    }

    /// Whether the wire stream carried any closing signal — a finish_reason
    /// chunk or the `[DONE]` marker. Post-commit synthesis only fires when
    /// neither arrived (B §4.2): a delivered finish_reason already closes the
    /// client stream, so an error chunk on top would contradict it.
    pub fn wire_terminal_seen(&self) -> bool {
        self.finish.is_some() || self.done
    }

    /// Upstream chunk `id` captured from the first parsed chunk — the echo
    /// identity for a synthesized terminal frame on post-commit truncation.
    pub fn upstream_id(&self) -> Option<&str> {
        self.upstream_id.as_deref()
    }

    /// Upstream chunk `model` captured from the first parsed chunk — the echo
    /// identity for a synthesized terminal frame on post-commit truncation.
    pub fn upstream_model(&self) -> Option<&str> {
        self.upstream_model.as_deref()
    }

    /// Whether real content (text / reasoning / tool_calls delta) was observed.
    /// The relay streaming hold's commit signal: once set, the response has
    /// begun reaching the client and must never be replaced by a failover.
    pub fn content_seen(&self) -> bool {
        self.content_seen
    }
}

/// Synthesized terminal frames for a post-commit upstream truncation
/// (OpenRouter convention: a chunk carrying `finish_reason:"error"` plus a
/// top-level `error` object, then the stream terminates — no `[DONE]`).
pub fn stream_error_frames(
    id: Option<&str>,
    model: Option<&str>,
    message: &str,
    created: i64,
) -> Vec<RawFrame> {
    let chunk = serde_json::json!({
        "id": id.unwrap_or("cardinal-error"),
        "object": "chat.completion.chunk",
        "created": created,
        "model": model.unwrap_or("unknown"),
        "choices": [{"index": 0, "delta": {}, "finish_reason": "error"}],
        "error": {"message": message, "type": "server_error", "code": 502},
    });
    vec![RawFrame {
        event: None,
        id: None,
        data: bytes::Bytes::from(chunk.to_string()),
    }]
}

// ---------- Zero-DOM SSE chunk observation ----------

fn drain_seq<'de, A: de::SeqAccess<'de>>(mut seq: A) -> Result<(), A::Error> {
    while seq.next_element::<de::IgnoredAny>()?.is_some() {}
    Ok(())
}

fn drain_map<'de, A: de::MapAccess<'de>>(mut map: A) -> Result<(), A::Error> {
    while map
        .next_entry::<de::IgnoredAny, de::IgnoredAny>()?
        .is_some()
    {}
    Ok(())
}

/// Borrowed-first string that tolerates escaped JSON strings (`Cow::Owned`)
/// and ignores non-string values (`null`, numbers, objects, arrays) like
/// `Value::as_str`.
struct LenientStr<'a>(Option<Cow<'a, str>>);

impl<'de> de::Deserialize<'de> for LenientStr<'de> {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = LenientStr<'de>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_borrowed_str<E: de::Error>(self, value: &'de str) -> Result<Self::Value, E> {
                Ok(LenientStr(Some(Cow::Borrowed(value))))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(LenientStr(Some(Cow::Owned(value.to_owned()))))
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(LenientStr(Some(Cow::Owned(value))))
            }

            fn visit_bool<E: de::Error>(self, _value: bool) -> Result<Self::Value, E> {
                Ok(LenientStr(None))
            }

            fn visit_i64<E: de::Error>(self, _value: i64) -> Result<Self::Value, E> {
                Ok(LenientStr(None))
            }

            fn visit_u64<E: de::Error>(self, _value: u64) -> Result<Self::Value, E> {
                Ok(LenientStr(None))
            }

            fn visit_f64<E: de::Error>(self, _value: f64) -> Result<Self::Value, E> {
                Ok(LenientStr(None))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(LenientStr(None))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
                drain_seq(seq)?;
                Ok(LenientStr(None))
            }

            fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                drain_map(map)?;
                Ok(LenientStr(None))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

/// Checks whether a JSON value is a non-empty string without keeping the string.
struct NonEmptyText(bool);

impl<'de> de::Deserialize<'de> for NonEmptyText {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = NonEmptyText;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(NonEmptyText(!value.is_empty()))
            }

            fn visit_bool<E: de::Error>(self, _value: bool) -> Result<Self::Value, E> {
                Ok(NonEmptyText(false))
            }

            fn visit_i64<E: de::Error>(self, _value: i64) -> Result<Self::Value, E> {
                Ok(NonEmptyText(false))
            }

            fn visit_u64<E: de::Error>(self, _value: u64) -> Result<Self::Value, E> {
                Ok(NonEmptyText(false))
            }

            fn visit_f64<E: de::Error>(self, _value: f64) -> Result<Self::Value, E> {
                Ok(NonEmptyText(false))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(NonEmptyText(false))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
                drain_seq(seq)?;
                Ok(NonEmptyText(false))
            }

            fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                drain_map(map)?;
                Ok(NonEmptyText(false))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

/// Checks whether a JSON value is a non-empty array without allocating a `Vec`.
struct NonEmptyArray(bool);

impl<'de> de::Deserialize<'de> for NonEmptyArray {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = NonEmptyArray;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let has_any = seq.next_element::<de::IgnoredAny>()?.is_some();
                if has_any {
                    drain_seq(seq)?;
                }
                Ok(NonEmptyArray(has_any))
            }

            fn visit_bool<E: de::Error>(self, _value: bool) -> Result<Self::Value, E> {
                Ok(NonEmptyArray(false))
            }

            fn visit_i64<E: de::Error>(self, _value: i64) -> Result<Self::Value, E> {
                Ok(NonEmptyArray(false))
            }

            fn visit_u64<E: de::Error>(self, _value: u64) -> Result<Self::Value, E> {
                Ok(NonEmptyArray(false))
            }

            fn visit_f64<E: de::Error>(self, _value: f64) -> Result<Self::Value, E> {
                Ok(NonEmptyArray(false))
            }

            fn visit_str<E: de::Error>(self, _value: &str) -> Result<Self::Value, E> {
                Ok(NonEmptyArray(false))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(NonEmptyArray(false))
            }

            fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                drain_map(map)?;
                Ok(NonEmptyArray(false))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

enum DeltaField {
    Content,
    ReasoningContent,
    Reasoning,
    ToolCalls,
    Other,
}

impl<'de> de::Deserialize<'de> for DeltaField {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl de::Visitor<'_> for Visitor {
            type Value = DeltaField;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("delta field name")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(match value {
                    "content" => DeltaField::Content,
                    "reasoning_content" => DeltaField::ReasoningContent,
                    "reasoning" => DeltaField::Reasoning,
                    "tool_calls" => DeltaField::ToolCalls,
                    _ => DeltaField::Other,
                })
            }
        }

        deserializer.deserialize_identifier(Visitor)
    }
}

#[derive(Default)]
struct ChoiceDelta {
    has_content: bool,
}

impl<'de> de::Deserialize<'de> for ChoiceDelta {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = ChoiceDelta;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut content = false;
                let mut reasoning_content = false;
                let mut reasoning = false;
                let mut tool_calls = false;
                while let Some(field) = map.next_key::<DeltaField>()? {
                    match field {
                        DeltaField::Content => {
                            content = map.next_value::<NonEmptyText>()?.0;
                        }
                        DeltaField::ReasoningContent => {
                            reasoning_content = map.next_value::<NonEmptyText>()?.0;
                        }
                        DeltaField::Reasoning => {
                            reasoning = map.next_value::<NonEmptyText>()?.0;
                        }
                        DeltaField::ToolCalls => {
                            tool_calls = map.next_value::<NonEmptyArray>()?.0;
                        }
                        DeltaField::Other => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(ChoiceDelta {
                    has_content: content || reasoning_content || reasoning || tool_calls,
                })
            }

            fn visit_bool<E: de::Error>(self, _value: bool) -> Result<Self::Value, E> {
                Ok(ChoiceDelta::default())
            }

            fn visit_i64<E: de::Error>(self, _value: i64) -> Result<Self::Value, E> {
                Ok(ChoiceDelta::default())
            }

            fn visit_u64<E: de::Error>(self, _value: u64) -> Result<Self::Value, E> {
                Ok(ChoiceDelta::default())
            }

            fn visit_f64<E: de::Error>(self, _value: f64) -> Result<Self::Value, E> {
                Ok(ChoiceDelta::default())
            }

            fn visit_str<E: de::Error>(self, _value: &str) -> Result<Self::Value, E> {
                Ok(ChoiceDelta::default())
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(ChoiceDelta::default())
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
                drain_seq(seq)?;
                Ok(ChoiceDelta::default())
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

enum ChoiceField {
    FinishReason,
    Delta,
    Other,
}

impl<'de> de::Deserialize<'de> for ChoiceField {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl de::Visitor<'_> for Visitor {
            type Value = ChoiceField;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("choice field name")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(match value {
                    "finish_reason" => ChoiceField::FinishReason,
                    "delta" => ChoiceField::Delta,
                    _ => ChoiceField::Other,
                })
            }
        }

        deserializer.deserialize_identifier(Visitor)
    }
}

#[derive(Default)]
struct FirstChoice<'a> {
    finish_reason: Option<Cow<'a, str>>,
    has_content: bool,
}

impl<'de> de::Deserialize<'de> for FirstChoice<'de> {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = FirstChoice<'de>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut finish_reason = None;
                let mut has_content = false;
                while let Some(field) = map.next_key::<ChoiceField>()? {
                    match field {
                        ChoiceField::FinishReason => {
                            finish_reason = map.next_value::<LenientStr<'de>>()?.0;
                        }
                        ChoiceField::Delta => {
                            has_content = map.next_value::<ChoiceDelta>()?.has_content;
                        }
                        ChoiceField::Other => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(FirstChoice {
                    finish_reason,
                    has_content,
                })
            }

            fn visit_bool<E: de::Error>(self, _value: bool) -> Result<Self::Value, E> {
                Ok(FirstChoice::default())
            }

            fn visit_i64<E: de::Error>(self, _value: i64) -> Result<Self::Value, E> {
                Ok(FirstChoice::default())
            }

            fn visit_u64<E: de::Error>(self, _value: u64) -> Result<Self::Value, E> {
                Ok(FirstChoice::default())
            }

            fn visit_f64<E: de::Error>(self, _value: f64) -> Result<Self::Value, E> {
                Ok(FirstChoice::default())
            }

            fn visit_str<E: de::Error>(self, _value: &str) -> Result<Self::Value, E> {
                Ok(FirstChoice::default())
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FirstChoice::default())
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
                drain_seq(seq)?;
                Ok(FirstChoice::default())
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

/// Deserializes only element 0 of `choices`, skipping any remaining elements
/// with `IgnoredAny` (zero `Vec` allocation).
struct FirstChoiceSlot<'a>(Option<FirstChoice<'a>>);

impl<'de> de::Deserialize<'de> for FirstChoiceSlot<'de> {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = FirstChoiceSlot<'de>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let first = seq.next_element::<FirstChoice<'de>>()?;
                if first.is_some() {
                    drain_seq(seq)?;
                }
                Ok(FirstChoiceSlot(first))
            }

            fn visit_bool<E: de::Error>(self, _value: bool) -> Result<Self::Value, E> {
                Ok(FirstChoiceSlot(None))
            }

            fn visit_i64<E: de::Error>(self, _value: i64) -> Result<Self::Value, E> {
                Ok(FirstChoiceSlot(None))
            }

            fn visit_u64<E: de::Error>(self, _value: u64) -> Result<Self::Value, E> {
                Ok(FirstChoiceSlot(None))
            }

            fn visit_f64<E: de::Error>(self, _value: f64) -> Result<Self::Value, E> {
                Ok(FirstChoiceSlot(None))
            }

            fn visit_str<E: de::Error>(self, _value: &str) -> Result<Self::Value, E> {
                Ok(FirstChoiceSlot(None))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FirstChoiceSlot(None))
            }

            fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                drain_map(map)?;
                Ok(FirstChoiceSlot(None))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

enum ChunkField {
    Id,
    Model,
    Error,
    Usage,
    Choices,
    Other,
}

impl<'de> de::Deserialize<'de> for ChunkField {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl de::Visitor<'_> for Visitor {
            type Value = ChunkField;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("chunk field name")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(match value {
                    "id" => ChunkField::Id,
                    "model" => ChunkField::Model,
                    "error" => ChunkField::Error,
                    "usage" => ChunkField::Usage,
                    "choices" => ChunkField::Choices,
                    _ => ChunkField::Other,
                })
            }
        }

        deserializer.deserialize_identifier(Visitor)
    }
}

#[derive(Default)]
struct ChatStreamChunk<'a> {
    id: Option<Cow<'a, str>>,
    model: Option<Cow<'a, str>>,
    error: Option<&'a RawValue>,
    usage: Option<&'a RawValue>,
    first_choice: Option<FirstChoice<'a>>,
}

impl<'de> de::Deserialize<'de> for ChatStreamChunk<'de> {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = ChatStreamChunk<'de>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut chunk = ChatStreamChunk::default();
                while let Some(field) = map.next_key::<ChunkField>()? {
                    match field {
                        ChunkField::Id => {
                            chunk.id = map.next_value::<LenientStr<'de>>()?.0;
                        }
                        ChunkField::Model => {
                            chunk.model = map.next_value::<LenientStr<'de>>()?.0;
                        }
                        ChunkField::Error => {
                            chunk.error = map.next_value::<Option<&'de RawValue>>()?;
                        }
                        ChunkField::Usage => {
                            chunk.usage = map.next_value::<Option<&'de RawValue>>()?;
                        }
                        ChunkField::Choices => {
                            chunk.first_choice = map.next_value::<FirstChoiceSlot<'de>>()?.0;
                        }
                        ChunkField::Other => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(chunk)
            }

            fn visit_bool<E: de::Error>(self, _value: bool) -> Result<Self::Value, E> {
                Ok(ChatStreamChunk::default())
            }

            fn visit_i64<E: de::Error>(self, _value: i64) -> Result<Self::Value, E> {
                Ok(ChatStreamChunk::default())
            }

            fn visit_u64<E: de::Error>(self, _value: u64) -> Result<Self::Value, E> {
                Ok(ChatStreamChunk::default())
            }

            fn visit_f64<E: de::Error>(self, _value: f64) -> Result<Self::Value, E> {
                Ok(ChatStreamChunk::default())
            }

            fn visit_str<E: de::Error>(self, _value: &str) -> Result<Self::Value, E> {
                Ok(ChatStreamChunk::default())
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(ChatStreamChunk::default())
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
                drain_seq(seq)?;
                Ok(ChatStreamChunk::default())
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

struct LenientU64(Option<u64>);

impl<'de> de::Deserialize<'de> for LenientU64 {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = LenientU64;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(LenientU64(Some(value)))
            }

            fn visit_bool<E: de::Error>(self, _value: bool) -> Result<Self::Value, E> {
                Ok(LenientU64(None))
            }

            fn visit_i64<E: de::Error>(self, _value: i64) -> Result<Self::Value, E> {
                Ok(LenientU64(None))
            }

            fn visit_f64<E: de::Error>(self, _value: f64) -> Result<Self::Value, E> {
                Ok(LenientU64(None))
            }

            fn visit_str<E: de::Error>(self, _value: &str) -> Result<Self::Value, E> {
                Ok(LenientU64(None))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(LenientU64(None))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
                drain_seq(seq)?;
                Ok(LenientU64(None))
            }

            fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                drain_map(map)?;
                Ok(LenientU64(None))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

struct LenientBool(Option<bool>);

impl<'de> de::Deserialize<'de> for LenientBool {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = LenientBool;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(LenientBool(Some(value)))
            }

            fn visit_i64<E: de::Error>(self, _value: i64) -> Result<Self::Value, E> {
                Ok(LenientBool(None))
            }

            fn visit_u64<E: de::Error>(self, _value: u64) -> Result<Self::Value, E> {
                Ok(LenientBool(None))
            }

            fn visit_f64<E: de::Error>(self, _value: f64) -> Result<Self::Value, E> {
                Ok(LenientBool(None))
            }

            fn visit_str<E: de::Error>(self, _value: &str) -> Result<Self::Value, E> {
                Ok(LenientBool(None))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(LenientBool(None))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
                drain_seq(seq)?;
                Ok(LenientBool(None))
            }

            fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                drain_map(map)?;
                Ok(LenientBool(None))
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

enum PromptDetailsField {
    CachedTokens,
    Other,
}

impl<'de> de::Deserialize<'de> for PromptDetailsField {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl de::Visitor<'_> for Visitor {
            type Value = PromptDetailsField;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("prompt_tokens_details field name")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(match value {
                    "cached_tokens" => PromptDetailsField::CachedTokens,
                    _ => PromptDetailsField::Other,
                })
            }
        }

        deserializer.deserialize_identifier(Visitor)
    }
}

#[derive(Default)]
struct RawPromptDetails {
    cached_tokens: Option<u64>,
}

impl<'de> de::Deserialize<'de> for RawPromptDetails {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = RawPromptDetails;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut details = RawPromptDetails::default();
                while let Some(field) = map.next_key::<PromptDetailsField>()? {
                    match field {
                        PromptDetailsField::CachedTokens => {
                            details.cached_tokens = map.next_value::<LenientU64>()?.0;
                        }
                        PromptDetailsField::Other => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(details)
            }

            fn visit_bool<E: de::Error>(self, _value: bool) -> Result<Self::Value, E> {
                Ok(RawPromptDetails::default())
            }

            fn visit_i64<E: de::Error>(self, _value: i64) -> Result<Self::Value, E> {
                Ok(RawPromptDetails::default())
            }

            fn visit_u64<E: de::Error>(self, _value: u64) -> Result<Self::Value, E> {
                Ok(RawPromptDetails::default())
            }

            fn visit_f64<E: de::Error>(self, _value: f64) -> Result<Self::Value, E> {
                Ok(RawPromptDetails::default())
            }

            fn visit_str<E: de::Error>(self, _value: &str) -> Result<Self::Value, E> {
                Ok(RawPromptDetails::default())
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RawPromptDetails::default())
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
                drain_seq(seq)?;
                Ok(RawPromptDetails::default())
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

enum CompletionDetailsField {
    ReasoningTokens,
    ReasoningTokensIncluded,
    Other,
}

impl<'de> de::Deserialize<'de> for CompletionDetailsField {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl de::Visitor<'_> for Visitor {
            type Value = CompletionDetailsField;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("completion_tokens_details field name")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(match value {
                    "reasoning_tokens" => CompletionDetailsField::ReasoningTokens,
                    "reasoning_tokens_included" => CompletionDetailsField::ReasoningTokensIncluded,
                    _ => CompletionDetailsField::Other,
                })
            }
        }

        deserializer.deserialize_identifier(Visitor)
    }
}

#[derive(Default)]
struct RawCompletionDetails {
    reasoning_tokens: Option<u64>,
    reasoning_tokens_included: Option<bool>,
}

impl<'de> de::Deserialize<'de> for RawCompletionDetails {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = RawCompletionDetails;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut details = RawCompletionDetails::default();
                while let Some(field) = map.next_key::<CompletionDetailsField>()? {
                    match field {
                        CompletionDetailsField::ReasoningTokens => {
                            details.reasoning_tokens = map.next_value::<LenientU64>()?.0;
                        }
                        CompletionDetailsField::ReasoningTokensIncluded => {
                            details.reasoning_tokens_included = map.next_value::<LenientBool>()?.0;
                        }
                        CompletionDetailsField::Other => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(details)
            }

            fn visit_bool<E: de::Error>(self, _value: bool) -> Result<Self::Value, E> {
                Ok(RawCompletionDetails::default())
            }

            fn visit_i64<E: de::Error>(self, _value: i64) -> Result<Self::Value, E> {
                Ok(RawCompletionDetails::default())
            }

            fn visit_u64<E: de::Error>(self, _value: u64) -> Result<Self::Value, E> {
                Ok(RawCompletionDetails::default())
            }

            fn visit_f64<E: de::Error>(self, _value: f64) -> Result<Self::Value, E> {
                Ok(RawCompletionDetails::default())
            }

            fn visit_str<E: de::Error>(self, _value: &str) -> Result<Self::Value, E> {
                Ok(RawCompletionDetails::default())
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RawCompletionDetails::default())
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
                drain_seq(seq)?;
                Ok(RawCompletionDetails::default())
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

enum UsageField {
    PromptTokens,
    CompletionTokens,
    PromptCacheHitTokens,
    PromptTokensDetails,
    CompletionTokensDetails,
    ReasoningTokens,
    Other,
}

impl<'de> de::Deserialize<'de> for UsageField {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl de::Visitor<'_> for Visitor {
            type Value = UsageField;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("usage field name")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(match value {
                    "prompt_tokens" => UsageField::PromptTokens,
                    "completion_tokens" => UsageField::CompletionTokens,
                    "prompt_cache_hit_tokens" => UsageField::PromptCacheHitTokens,
                    "prompt_tokens_details" => UsageField::PromptTokensDetails,
                    "completion_tokens_details" => UsageField::CompletionTokensDetails,
                    "reasoning_tokens" => UsageField::ReasoningTokens,
                    _ => UsageField::Other,
                })
            }
        }

        deserializer.deserialize_identifier(Visitor)
    }
}

#[derive(Default)]
struct RawUsage {
    prompt_tokens: Option<u64>,
    completion_tokens: Option<u64>,
    prompt_cache_hit_tokens: Option<u64>,
    prompt_tokens_details: RawPromptDetails,
    completion_tokens_details: RawCompletionDetails,
    reasoning_tokens: Option<u64>,
}

impl<'de> de::Deserialize<'de> for RawUsage {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = RawUsage;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut usage = RawUsage::default();
                while let Some(field) = map.next_key::<UsageField>()? {
                    match field {
                        UsageField::PromptTokens => {
                            usage.prompt_tokens = map.next_value::<LenientU64>()?.0;
                        }
                        UsageField::CompletionTokens => {
                            usage.completion_tokens = map.next_value::<LenientU64>()?.0;
                        }
                        UsageField::PromptCacheHitTokens => {
                            usage.prompt_cache_hit_tokens = map.next_value::<LenientU64>()?.0;
                        }
                        UsageField::PromptTokensDetails => {
                            usage.prompt_tokens_details = map.next_value::<RawPromptDetails>()?;
                        }
                        UsageField::CompletionTokensDetails => {
                            usage.completion_tokens_details =
                                map.next_value::<RawCompletionDetails>()?;
                        }
                        UsageField::ReasoningTokens => {
                            usage.reasoning_tokens = map.next_value::<LenientU64>()?.0;
                        }
                        UsageField::Other => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(usage)
            }

            fn visit_bool<E: de::Error>(self, _value: bool) -> Result<Self::Value, E> {
                Ok(RawUsage::default())
            }

            fn visit_i64<E: de::Error>(self, _value: i64) -> Result<Self::Value, E> {
                Ok(RawUsage::default())
            }

            fn visit_u64<E: de::Error>(self, _value: u64) -> Result<Self::Value, E> {
                Ok(RawUsage::default())
            }

            fn visit_f64<E: de::Error>(self, _value: f64) -> Result<Self::Value, E> {
                Ok(RawUsage::default())
            }

            fn visit_str<E: de::Error>(self, _value: &str) -> Result<Self::Value, E> {
                Ok(RawUsage::default())
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RawUsage::default())
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
                drain_seq(seq)?;
                Ok(RawUsage::default())
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

fn parse_usage_raw(raw: &RawValue) -> Option<UsageCounts> {
    let usage: RawUsage = serde_json::from_str(raw.get()).ok()?;
    let input_tokens = usage.prompt_tokens?;
    let output_tokens = usage.completion_tokens?;
    Some(UsageCounts {
        input_tokens,
        output_tokens,
        calls: 0,
        cached_input_tokens: usage
            .prompt_cache_hit_tokens
            .or(usage.prompt_tokens_details.cached_tokens),
        reasoning_output_tokens: usage
            .completion_tokens_details
            .reasoning_tokens
            .or(usage.reasoning_tokens),
        reasoning_tokens_included: usage.completion_tokens_details.reasoning_tokens_included,
        ..Default::default()
    })
}
