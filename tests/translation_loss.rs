//! Loss-label baseline for the request-conversion hops the critical-loss gate
//! guards. A benign Chat → Responses replay and benign Messages → Chat /
//! Messages → Responses replays must report only warnings; signed/redacted
//! thinking and dropped tool-result error flags are reported as loss labels
//! (thinking signatures are advisory because the thinking text still
//! translates; opaque thinking and a lost error flag gate the candidate).

use bytes::Bytes;
use cardinal::protocol::sse::RawFrame;
use cardinal::protocol::{self, Decoder, ProtocolId, TargetView, Terminal};
use cardinal::translation::stream::StreamTranslator;
use cardinal::translation::{self, for_protocol};
use serde_json::{Value, json};

fn labels(body: &Value, source: ProtocolId, target: ProtocolId) -> Vec<&'static str> {
    let source_dialect = for_protocol(source).expect("source dialect");
    let target_dialect = for_protocol(target).expect("target dialect");
    let (ir, mut dropped) = (source_dialect.to_ir)(body, u64::MAX).expect("source parses");
    let (_, emitted) = (target_dialect.from_ir)(&ir, "gpt-5.4").expect("target builds");
    dropped.extend(emitted);
    dropped
}

#[test]
fn benign_chat_to_responses_replay_has_no_critical_loss() {
    let body = json!({
        "model": "gpt-5.4",
        "messages": [
            {"role": "user", "content": "weather in Paris?"},
            {"role": "assistant", "content": null, "reasoning_content": "check tool",
             "tool_calls": [{"id": "call_1", "type": "function",
                             "function": {"name": "weather", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": "call_1", "content": "sunny"}
        ]
    });
    let dropped = labels(&body, ProtocolId::OpenAiChat, ProtocolId::OpenAiResponses);
    assert!(
        !dropped.iter().any(|label| matches!(
            *label,
            "thinking.signature" | "redacted_thinking" | "tool_result.is_error"
        )),
        "benign tool replay must stay a warning-only hop: {dropped:?}"
    );
}

#[test]
fn native_messages_kernel_keeps_signed_thinking_untouched() {
    // The gate is on the translation branch only. A native Messages candidate
    // goes through `protocol::prepare`, which writes the client tree verbatim.
    let body = json!({
        "model": "claude-sonnet-4-5",
        "max_tokens": 1024,
        "messages": [
            {"role": "user", "content": "plan"},
            {"role": "assistant", "content": [
                {"type": "thinking", "thinking": "draft", "signature": "sig_1"}
            ]}
        ]
    });
    let target = TargetView {
        protocol: ProtocolId::AnthropicMessages,
        endpoint: "/v1/messages",
        stream_endpoint: None,
        upstream_model: "claude-sonnet-4-5",
        kas_call: None,
        forced: &[],
        required: &[],
    };
    let prepared = protocol::prepare(
        ProtocolId::AnthropicMessages,
        &body,
        &target,
        false,
        &[],
        false,
        protocol::openai_chat::ChatDialect::NATIVE,
    )
    .expect("native messages preparation must not gate");
    let outgoing: Value = serde_json::from_slice(&prepared.body).expect("valid JSON");
    assert_eq!(
        outgoing["messages"][1]["content"][0]["signature"], "sig_1",
        "native passthrough must preserve the signed block"
    );
}

#[test]
fn messages_translation_reports_loss_labels() {
    let signed = json!({
        "model": "claude-sonnet-4-5",
        "max_tokens": 1024,
        "messages": [
            {"role": "user", "content": "plan"},
            {"role": "assistant", "content": [
                {"type": "thinking", "thinking": "draft", "signature": "sig_1"}
            ]}
        ]
    });
    let redacted = json!({
        "model": "claude-sonnet-4-5",
        "max_tokens": 1024,
        "messages": [
            {"role": "user", "content": "plan"},
            {"role": "assistant", "content": [
                {"type": "redacted_thinking", "data": "opaque"}
            ]}
        ]
    });
    let error_tool = json!({
        "model": "claude-sonnet-4-5",
        "max_tokens": 1024,
        "messages": [
            {"role": "assistant", "content": [
                {"type": "tool_use", "id": "tu_1", "name": "weather", "input": {}}
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "tu_1", "content": "boom",
                 "is_error": true}
            ]}
        ]
    });
    for target in [ProtocolId::OpenAiChat, ProtocolId::OpenAiResponses] {
        assert!(
            labels(&signed, ProtocolId::AnthropicMessages, target).contains(&"thinking.signature"),
            "signed thinking must be reported on {target:?}"
        );
        assert!(
            labels(&redacted, ProtocolId::AnthropicMessages, target).contains(&"redacted_thinking"),
            "redacted thinking must be reported on {target:?}"
        );
        assert!(
            labels(&error_tool, ProtocolId::AnthropicMessages, target)
                .contains(&"tool_result.is_error"),
            "a dropped error flag must be reported on {target:?}"
        );
    }
    let (ir, _) = (for_protocol(ProtocolId::AnthropicMessages)
        .expect("messages dialect")
        .to_ir)(&signed, u64::MAX)
    .expect("signed Messages body parses");
    let (chat, _) = (for_protocol(ProtocolId::OpenAiChat)
        .expect("chat dialect")
        .from_ir)(&ir, "gpt-5.4")
    .expect("signed thinking translates to chat");
    assert_eq!(
        chat["messages"][1]["reasoning_content"], "draft",
        "dropping the signature must keep the thinking text for a chat failover"
    );
}

#[test]
fn translation_public_api_is_unchanged_for_a_benign_messages_body() {
    let body = json!({
        "model": "claude-sonnet-4-5",
        "max_tokens": 1024,
        "messages": [{"role": "user", "content": "hello"}]
    });
    let source = for_protocol(ProtocolId::AnthropicMessages).expect("messages dialect");
    let (ir, _) = (source.to_ir)(&body, u64::MAX).expect("source parses");
    for target in [ProtocolId::OpenAiChat, ProtocolId::OpenAiResponses] {
        let dialect = for_protocol(target).expect("target dialect");
        let (out, dropped) = (dialect.from_ir)(&ir, "gpt-5.4").expect("target builds");
        assert!(
            out.get("model").is_some(),
            "a body was emitted for {target:?}"
        );
        assert!(
            !dropped.iter().any(|label| matches!(
                *label,
                "thinking.signature" | "redacted_thinking" | "tool_result.is_error"
            )),
            "benign Messages replay must stay warning-only on {target:?}: {dropped:?}"
        );
    }
    // Keep the `translation` import honest: the dialect registry is the API.
    let _ = translation::dialect(ProtocolId::OpenAiChat);
}

/// Messages frames with the usage the protocol actually reports: input at
/// `message_start`, final output at `message_delta` ahead of the stop reason.
fn messages_frames() -> Vec<RawFrame> {
    [
        (
            "message_start",
            json!({"type": "message_start", "message": {"usage": {
                "input_tokens": 11, "output_tokens": 0
            }}}),
        ),
        (
            "content_block_start",
            json!({"type": "content_block_start", "index": 0,
                   "content_block": {"type": "text", "text": ""}}),
        ),
        (
            "content_block_delta",
            json!({"type": "content_block_delta", "index": 0,
                   "delta": {"type": "text_delta", "text": "hello"}}),
        ),
        (
            "content_block_stop",
            json!({"type": "content_block_stop", "index": 0}),
        ),
        (
            "message_delta",
            json!({"type": "message_delta",
                   "delta": {"stop_reason": "end_turn", "stop_sequence": null},
                   "usage": {"output_tokens": 7}}),
        ),
        ("message_stop", json!({"type": "message_stop"})),
    ]
    .into_iter()
    .map(|(event, data)| RawFrame {
        event: Some(event.to_owned()),
        id: None,
        data: Bytes::from(data.to_string()),
    })
    .collect()
}

fn translated_messages_stream(client: ProtocolId) -> (Vec<RawFrame>, Terminal) {
    let mut decoder = Decoder::new(ProtocolId::AnthropicMessages, None);
    let mut translator = StreamTranslator::new(
        client,
        ProtocolId::AnthropicMessages,
        "claude-sonnet-4-5",
        "req-baseline",
    )
    .expect("client protocol supports translated streams");
    let mut out = Vec::new();
    for frame in messages_frames() {
        let events = decoder.observe_raw(&frame).expect("message frame decodes");
        out.extend(translator.translate(events).expect("events translate"));
    }
    (out, decoder.finish())
}

fn json_frame(frame: &RawFrame) -> Value {
    serde_json::from_slice(&frame.data).expect("translated frame is JSON")
}

/// A non-critical Messages stream still reaches both Chat and Responses
/// clients: the gate applies to request content, not to an ordinary stream.
#[test]
fn messages_stream_baseline_reaches_chat_and_responses() {
    let (chat_frames, terminal) = translated_messages_stream(ProtocolId::OpenAiChat);
    assert!(matches!(terminal, Terminal::Completed));
    let chunks: Vec<Value> = chat_frames
        .iter()
        .filter(|frame| frame.data.as_ref() != b"[DONE]")
        .map(json_frame)
        .collect();
    let usage: Vec<&Value> = chunks
        .iter()
        .filter(|chunk| chunk.get("usage").is_some())
        .collect();
    assert_eq!(
        usage.len(),
        1,
        "the full usage record must be carried once: {chunks:?}"
    );
    assert_eq!(usage[0]["usage"]["prompt_tokens"], 11);
    assert_eq!(usage[0]["usage"]["completion_tokens"], 7);
    assert_eq!(usage[0]["choices"][0]["finish_reason"], "stop");

    let (responses_frames, _) = translated_messages_stream(ProtocolId::OpenAiResponses);
    let completed: Vec<Value> = responses_frames
        .iter()
        .filter(|frame| frame.event.as_deref() == Some("response.completed"))
        .map(json_frame)
        .collect();
    assert_eq!(completed.len(), 1, "one terminal response per stream");
    assert_eq!(completed[0]["response"]["usage"]["input_tokens"], 11);
    assert_eq!(completed[0]["response"]["usage"]["output_tokens"], 7);
}
