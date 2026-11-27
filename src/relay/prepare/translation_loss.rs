//! Gate tests for critical request-conversion loss on translated candidates.
//!
//! These exercise the same `prepare_translated` path the candidate loop uses:
//! one cached `ClientIr` per dispatch, a real target kernel, and no upstream
//! call. A gated candidate must fail before a body is sent.

use super::super::failover;
use super::*;
use serde_json::json;

fn prepare_with(
    body: &Value,
    client_ir: &mut ClientIr,
    upstream: ProtocolId,
) -> Result<PreparedBody, ProtocolError> {
    let endpoint = match upstream {
        ProtocolId::OpenAiResponses => "/v1/responses",
        _ => "/v1/chat/completions",
    };
    let target = TargetView {
        protocol: upstream,
        endpoint,
        stream_endpoint: None,
        upstream_model: "gpt-5.4",
        kas_call: None,
        forced: &[],
        required: &[],
    };
    prepare_translated(
        body,
        client_ir,
        ProtocolId::AnthropicMessages,
        upstream,
        &target,
        false,
        WireTweaks {
            skip: &[],
            fixups: ChatFixups::default(),
            supported_efforts: None,
            route_efforts: None,
            dial: capabilities::effort_dial("generic", "gpt-5.4"),
            chat_dialect: protocol::openai_chat::ChatDialect::NATIVE,
            kiro_profile_arn: None,
            prompt_scope: None,
            cursor_max_mode: false,
        },
    )
}

fn messages_body(content: Value, assistant_content: Value) -> Value {
    json!({
        "model": "claude-sonnet-4-5",
        "max_tokens": 1024,
        "messages": [
            {"role": "user", "content": content},
            {"role": "assistant", "content": assistant_content}
        ]
    })
}

fn gated(body: &Value, ir: &mut ClientIr, upstream: ProtocolId) {
    let error = match prepare_with(body, ir, upstream) {
        Ok(_) => panic!("a candidate that provably loses critical content must be gated"),
        Err(error) => error,
    };
    assert_eq!(error.code(), "translation_loss_unrepresentable");
    assert_eq!(error.status(), 400);
}

#[test]
fn signed_and_redacted_thinking_gate_every_translated_candidate() {
    let signed = messages_body(
        json!("plan a trip"),
        json!([{"type": "thinking", "thinking": "check the weather", "signature": "sig_1"}]),
    );
    let redacted = messages_body(
        json!("plan a trip"),
        json!([{"type": "redacted_thinking", "data": "opaque"}]),
    );
    for body in [&signed, &redacted] {
        // One IR per dispatch, reused for both candidates: the gate must stick.
        let mut ir = ClientIr::default();
        gated(body, &mut ir, ProtocolId::OpenAiChat);
        gated(body, &mut ir, ProtocolId::OpenAiResponses);
    }
}

#[test]
fn error_tool_results_gate_every_translated_candidate() {
    let body = json!({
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
    let mut ir = ClientIr::default();
    gated(&body, &mut ir, ProtocolId::OpenAiChat);
    gated(&body, &mut ir, ProtocolId::OpenAiResponses);
}

#[test]
fn noncritical_losses_still_allow_a_translated_candidate() {
    let unsigned = messages_body(
        json!("plan a trip"),
        json!([{"type": "thinking", "thinking": "check the weather"}]),
    );
    let mut ir = ClientIr::default();
    let prepared = prepare_with(&unsigned, &mut ir, ProtocolId::OpenAiChat)
        .expect("unsigned thinking is a warning, not a gate");
    assert!(
        prepared
            .prepared
            .body
            .as_ref()
            .windows(17)
            .any(|window| window == b"reasoning_content"),
        "unsigned thinking should replay as reasoning_content"
    );

    let clean_result = json!({
        "model": "claude-sonnet-4-5",
        "max_tokens": 1024,
        "messages": [
            {"role": "assistant", "content": [
                {"type": "tool_use", "id": "tu_1", "name": "weather", "input": {}}
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "tu_1", "content": "sunny",
                 "is_error": false}
            ]}
        ]
    });
    let mut ir = ClientIr::default();
    prepare_with(&clean_result, &mut ir, ProtocolId::OpenAiResponses)
        .expect("an ordinary tool result must still translate");
}

#[test]
fn a_gated_candidate_is_blameless_and_reports_a_stable_client_error() {
    let error = ProtocolError::TranslationLossUnrepresentable;
    assert_eq!(error.code(), "translation_loss_unrepresentable");
    assert_eq!(error.status(), 400);
    assert_eq!(error.openai_type(), "invalid_request_error");
    assert_eq!(
        failover::AttemptError::Protocol(error).message(),
        "the request contains thinking or tool-result content that cannot be translated safely"
    );
    assert_eq!(
        failover::classify(&failover::AttemptError::Protocol(error)),
        failover::Failure::Blameless
    );
    assert_eq!(
        failover::Failure::Blameless.rest_target(
            failover::RateLimitPolicy::Rest,
            3,
            jiff::Timestamp::now()
        ),
        None,
        "a gated candidate must not be rested"
    );
}
