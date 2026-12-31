use super::*;
use crate::relay::RelayRequest;
use serde_json::json;

fn test_target(model: &str) -> TargetView<'_> {
    TargetView {
        protocol: ProtocolId::OpenAiChat,
        endpoint: "https://example.invalid/v1/chat/completions",
        stream_endpoint: None,
        upstream_model: model,
        kas_call: None,
        forced: &[],
        required: &[],
    }
}

fn parse_raw_fields(json_bytes: &[u8]) -> BTreeMap<String, Box<RawValue>> {
    serde_json::from_slice(json_bytes).expect("valid JSON object fixture")
}

// ---------- observe_raw_for_relay ----------

#[test]
fn observe_raw_for_relay_handles_finish_reason_null_and_usage_null() {
    let mut decoder = StreamDecoder::new();

    // Standard OpenAI role-only first frame with finish_reason:null and usage:null.
    let role_frame = br#"{"id":"chatcmpl-1","object":"chat.completion.chunk","created":1,"model":"gpt-4o-2024","choices":[{"index":0,"delta":{"role":"assistant","content":""},"finish_reason":null}],"usage":null}"#;
    decoder
        .observe_raw_for_relay(role_frame)
        .expect("role frame should parse");
    assert_eq!(decoder.upstream_id(), Some("chatcmpl-1"));
    assert_eq!(decoder.upstream_model(), Some("gpt-4o-2024"));
    assert!(!decoder.content_seen());
    assert!(decoder.usage_ref().is_none());
    assert!(!decoder.wire_terminal_seen());

    // Normal delta frame with escaped newline, finish_reason:null, usage:null, and a different id/model (must keep first).
    let delta_frame = br#"{"id":"chatcmpl-2","model":"other-model","choices":[{"index":0,"delta":{"content":"hello\n\"world\""},"finish_reason":null}],"usage":null}"#;
    decoder
        .observe_raw_for_relay(delta_frame)
        .expect("delta frame should parse");
    assert_eq!(decoder.upstream_id(), Some("chatcmpl-1"));
    assert_eq!(decoder.upstream_model(), Some("gpt-4o-2024"));
    assert!(decoder.content_seen());
    assert!(decoder.usage_ref().is_none());
    assert!(!decoder.wire_terminal_seen());

    // Final stop frame.
    let stop_frame = br#"{"id":"chatcmpl-1","model":"gpt-4o-2024","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":null}"#;
    decoder
        .observe_raw_for_relay(stop_frame)
        .expect("stop frame should parse");
    assert!(decoder.wire_terminal_seen());
    assert!(!decoder.terminal_seen());
    assert_eq!(decoder.finish(), Terminal::Completed);

    // Usage-only trailing chunk with empty choices array.
    let usage_frame = br#"{"id":"chatcmpl-1","model":"gpt-4o-2024","choices":[],"usage":{"prompt_tokens":120,"completion_tokens":45,"prompt_tokens_details":{"cached_tokens":80},"completion_tokens_details":{"reasoning_tokens":12,"reasoning_tokens_included":true}}}"#;
    decoder
        .observe_raw_for_relay(usage_frame)
        .expect("usage frame should parse");
    assert_eq!(
        decoder.usage(),
        Some(UsageCounts {
            input_tokens: 120,
            output_tokens: 45,
            calls: 0,
            cached_input_tokens: Some(80),
            reasoning_output_tokens: Some(12),
            reasoning_tokens_included: Some(true),
            ..Default::default()
        })
    );

    decoder
        .observe_raw_for_relay(b"[DONE]")
        .expect("[DONE] should succeed");
    assert!(decoder.terminal_seen());
    assert_eq!(decoder.finish(), Terminal::Completed);
}

#[test]
fn observe_raw_for_relay_spaced_json_and_tool_calls_boundaries() {
    // Empty tool_calls array must NOT mark content_seen.
    let mut decoder = StreamDecoder::new();
    let empty_tools =
        br#"{ "choices" : [ { "delta" : { "tool_calls" : [] } , "finish_reason" : null } ] }"#;
    decoder
        .observe_raw_for_relay(empty_tools)
        .expect("empty tool_calls frame should parse");
    assert!(!decoder.content_seen());

    // Non-empty tool_calls array MUST mark content_seen.
    let non_empty_tools = br#"{ "choices" : [ { "delta" : { "tool_calls" : [ { "index" : 0 , "id" : "call_1" , "function" : { "name" : "get_weather" , "arguments" : "" } } ] } , "finish_reason" : null } ] }"#;
    decoder
        .observe_raw_for_relay(non_empty_tools)
        .expect("non-empty tool_calls frame should parse");
    assert!(decoder.content_seen());

    // Spaced content delta MUST mark content_seen.
    let mut spaced_decoder = StreamDecoder::new();
    let spaced_content =
        br#"{ "choices" : [ { "delta" : { "content" : "hi" } , "finish_reason" : null } ] }"#;
    spaced_decoder
        .observe_raw_for_relay(spaced_content)
        .expect("spaced content should parse");
    assert!(spaced_decoder.content_seen());
}

#[test]
fn observe_raw_for_relay_reasoning_fields_and_multi_choices() {
    // Empty reasoning strings must not trigger content_seen.
    let mut decoder = StreamDecoder::new();
    decoder
        .observe_raw_for_relay(
            br#"{"choices":[{"delta":{"reasoning_content":"","reasoning":""},"finish_reason":null}]}"#,
        )
        .expect("empty reasoning should parse");
    assert!(!decoder.content_seen());

    // Non-empty reasoning_content triggers content_seen.
    decoder
        .observe_raw_for_relay(
            br#"{"choices":[{"delta":{"reasoning_content":"thinking"},"finish_reason":null}]}"#,
        )
        .expect("reasoning_content should parse");
    assert!(decoder.content_seen());

    // Non-empty reasoning triggers content_seen.
    let mut alt_decoder = StreamDecoder::new();
    alt_decoder
        .observe_raw_for_relay(
            br#"{"choices":[{"delta":{"reasoning":"plan"},"finish_reason":null}]}"#,
        )
        .expect("reasoning should parse");
    assert!(alt_decoder.content_seen());

    // Only choices[0] is inspected; choices[1] is skipped.
    let mut multi_decoder = StreamDecoder::new();
    multi_decoder
        .observe_raw_for_relay(
            br#"{"choices":[{"delta":{},"finish_reason":"length"},{"delta":{"content":"ignored"},"finish_reason":"stop"}]}"#,
        )
        .expect("multi-choice chunk should parse");
    assert!(!multi_decoder.content_seen());
    assert_eq!(multi_decoder.finish(), Terminal::Incomplete);
}

#[test]
fn observe_raw_for_relay_usage_fallbacks_and_error_and_malformed() {
    // DeepSeek-style prompt_cache_hit_tokens + top-level reasoning_tokens.
    let mut decoder = StreamDecoder::new();
    decoder
        .observe_raw_for_relay(
            br#"{"error":null,"choices":[],"usage":{"prompt_tokens":50,"completion_tokens":10,"prompt_cache_hit_tokens":20,"reasoning_tokens":4}}"#,
        )
        .expect("null error and alt usage should succeed");
    assert_eq!(
        decoder.usage(),
        Some(UsageCounts {
            input_tokens: 50,
            output_tokens: 10,
            calls: 0,
            cached_input_tokens: Some(20),
            reasoning_output_tokens: Some(4),
            ..Default::default()
        })
    );

    // Non-null error rejects with UpstreamError.
    let mut err_decoder = StreamDecoder::new();
    let err = err_decoder.observe_raw_for_relay(br#"{"error":{"message":"overloaded"}}"#);
    assert_eq!(err, Err(ProtocolError::UpstreamError));

    // Malformed JSON rejects with InvalidUpstreamResponse and must NOT set saw_payload.
    let mut bad_decoder = StreamDecoder::new();
    assert_eq!(
        bad_decoder.observe_raw_for_relay(b"{\"choices\":["),
        Err(ProtocolError::InvalidUpstreamResponse)
    );
    bad_decoder
        .observe_raw_for_relay(b"   ")
        .expect("empty trimmed frame is a no-op");
    bad_decoder
        .observe_raw_for_relay(b"[DONE]")
        .expect("[DONE] parses");
    assert_eq!(
        bad_decoder.finish(),
        Terminal::Failed,
        "malformed frame must not set saw_payload"
    );

    // Invalid UTF-8 rejects with InvalidUpstreamResponse.
    let mut utf8_decoder = StreamDecoder::new();
    assert_eq!(
        utf8_decoder.observe_raw_for_relay(&[0xff, 0xfe]),
        Err(ProtocolError::InvalidUpstreamResponse)
    );

    // Escaped id/model strings capture decoded values; non-string id is ignored.
    let mut escaped_decoder = StreamDecoder::new();
    escaped_decoder
        .observe_raw_for_relay(br#"{"id":123,"model":"gpt-\"4o\"","choices":[]}"#)
        .expect("non-string id and escaped model should parse");
    assert_eq!(escaped_decoder.upstream_id(), None);
    assert_eq!(escaped_decoder.upstream_model(), Some("gpt-\"4o\""));
}

// ---------- prepare_raw_with_effort ----------

fn assert_prepare_raw_matches_value(
    client_body: &Value,
    upstream_model: &str,
    stream: bool,
    skip: &[&str],
    dialect: ChatDialect,
    effort: &Value,
) {
    let target = test_target(upstream_model);
    let expected = prepare_with_effort(client_body, &target, stream, skip, false, dialect, effort)
        .expect("prepare_with_effort should succeed");
    let raw_bytes = serde_json::to_vec(client_body).expect("serialize fixture");
    let raw_fields = parse_raw_fields(&raw_bytes);
    let actual = prepare_raw_with_effort(
        &raw_fields,
        raw_bytes.len(),
        &target,
        stream,
        skip,
        dialect,
        effort,
    )
    .expect("prepare_raw_with_effort should succeed");

    assert_eq!(actual.url, expected.url);
    assert_eq!(actual.stream, expected.stream);
    assert_eq!(actual.protocol, expected.protocol);
    assert_eq!(actual.content_type, expected.content_type);

    let expected_json: Value = serde_json::from_slice(&expected.body).expect("expected valid JSON");
    let actual_json: Value = serde_json::from_slice(&actual.body).expect("actual valid JSON");
    assert_eq!(actual_json, expected_json);
    assert_eq!(actual.body, expected.body);
}

#[test]
fn prepare_raw_matches_prepare_with_effort_across_modes_and_dialects() {
    let base = json!({
        "model": "client-alias",
        "messages": [
            {"role": "system", "content": "Be concise."},
            {"role": "user", "content": "Explain Rust borrowing."}
        ],
        "tools": [
            {"type": "function", "function": {"name": "search", "parameters": {"type": "object"}}}
        ],
        "temperature": 0.7,
        "top_p": 0.9,
        "logprobs": true,
        "top_logprobs": 2,
        "max_tokens": 512,
        "store": true,
        "reasoning_effort": "xhigh",
        "thinking": {"type": "enabled", "effort": "xhigh"}
    });

    // Non-streaming native.
    assert_prepare_raw_matches_value(
        &base,
        "upstream-model",
        false,
        &[],
        ChatDialect::NATIVE,
        &Value::Null,
    );

    // Streaming without stream_options -> pins include_usage: true.
    assert_prepare_raw_matches_value(
        &base,
        "upstream-model",
        true,
        &[],
        ChatDialect::NATIVE,
        &Value::Null,
    );

    // Streaming with skip stream_options & store.
    assert_prepare_raw_matches_value(
        &base,
        "upstream-model",
        true,
        &["stream_options", "store"],
        ChatDialect::NATIVE,
        &Value::Null,
    );

    // Streaming with existing stream_options (overwrite include_usage and preserve siblings).
    let mut with_opts = base.clone();
    with_opts["stream_options"] = json!({"include_usage": false, "extra": 42});
    assert_prepare_raw_matches_value(
        &with_opts,
        "upstream-model",
        true,
        &[],
        ChatDialect::NATIVE,
        &Value::Null,
    );

    // Streaming with existing stream_options lacking include_usage -> appends it.
    let mut with_partial_opts = base.clone();
    with_partial_opts["stream_options"] = json!({"extra": "keep"});
    assert_prepare_raw_matches_value(
        &with_partial_opts,
        "upstream-model",
        true,
        &[],
        ChatDialect::NATIVE,
        &Value::Null,
    );

    // Non-streaming preserves stream_options untouched.
    assert_prepare_raw_matches_value(
        &with_opts,
        "upstream-model",
        false,
        &[],
        ChatDialect::NATIVE,
        &Value::Null,
    );

    // Scalar and nested effort overrides.
    let effort_overrides = json!({
        "reasoning_effort": "high",
        "thinking": {"effort": "medium"}
    });
    assert_prepare_raw_matches_value(
        &base,
        "upstream-model",
        true,
        &[],
        ChatDialect::NATIVE,
        &effort_overrides,
    );

    // Reasoning dialect: omit sampling/logprobs + rename max_tokens -> max_completion_tokens.
    let reasoning_dialect = ChatDialect {
        max_completion_tokens_only: true,
        omit_reasoning_sampling: true,
        ..ChatDialect::NATIVE
    };
    assert_prepare_raw_matches_value(
        &base,
        "o3-mini",
        true,
        &[],
        reasoning_dialect,
        &effort_overrides,
    );

    // max_tokens_only renames max_completion_tokens -> max_tokens.
    let max_completion_only_body = json!({
        "model": "alias",
        "messages": [{"role": "user", "content": "hi"}],
        "max_completion_tokens": 256
    });
    let max_tokens_only = ChatDialect {
        max_tokens_only: true,
        ..ChatDialect::NATIVE
    };
    assert_prepare_raw_matches_value(
        &max_completion_only_body,
        "upstream",
        false,
        &[],
        max_tokens_only,
        &Value::Null,
    );

    // Both max_tokens and max_completion_tokens equal -> deduplicated under either dialect.
    let both_caps = json!({
        "model": "alias",
        "messages": [{"role": "user", "content": "hi"}],
        "max_tokens": 256,
        "max_completion_tokens": 256
    });
    assert_prepare_raw_matches_value(
        &both_caps,
        "upstream",
        false,
        &[],
        max_tokens_only,
        &Value::Null,
    );
    assert_prepare_raw_matches_value(
        &both_caps,
        "upstream",
        false,
        &[],
        reasoning_dialect,
        &Value::Null,
    );
}

#[test]
fn prepare_raw_validation_and_fail_closed_dialects() {
    let target = test_target("upstream");
    let invalid_cases = [
        json!({"messages": [{"role": "user", "content": "hi"}]}),
        json!({"model": 123, "messages": [{"role": "user", "content": "hi"}]}),
        json!({"model": "m", "messages": []}),
        json!({"model": "m", "messages": "not-array"}),
        json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "max_tokens": 0}),
        json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "max_tokens": -5}),
        json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "max_tokens": 1.5}),
        json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "max_tokens": "10"}),
        json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "max_tokens": 10, "max_completion_tokens": 20}),
    ];
    for case in invalid_cases {
        assert_eq!(validate_request(&case), Err(ProtocolError::InvalidRequest));
        let raw_bytes = serde_json::to_vec(&case).expect("serialize invalid fixture");
        let raw_fields = parse_raw_fields(&raw_bytes);
        assert_eq!(
            prepare_raw_with_effort(
                &raw_fields,
                raw_bytes.len(),
                &target,
                false,
                &[],
                ChatDialect::NATIVE,
                &Value::Null,
            )
            .err(),
            Some(ProtocolError::InvalidRequest),
            "case should fail raw validation: {case}"
        );
    }

    // Non-object stream_options fails on streaming.
    let bad_stream_opts = json!({
        "model": "m",
        "messages": [{"role": "user", "content": "hi"}],
        "stream_options": 123
    });
    let raw_bytes = serde_json::to_vec(&bad_stream_opts).expect("serialize");
    let raw_fields = parse_raw_fields(&raw_bytes);
    assert_eq!(
        prepare_raw_with_effort(
            &raw_fields,
            raw_bytes.len(),
            &target,
            true,
            &[],
            ChatDialect::NATIVE,
            &Value::Null,
        )
        .err(),
        Some(ProtocolError::InvalidRequest)
    );

    // WorkBuddy dialect (system_first / developer_as_system) must fail closed on raw path.
    let valid = json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]});
    let valid_bytes = serde_json::to_vec(&valid).expect("serialize");
    let valid_fields = parse_raw_fields(&valid_bytes);
    assert_eq!(
        prepare_raw_with_effort(
            &valid_fields,
            valid_bytes.len(),
            &target,
            false,
            &[],
            ChatDialect::WORKBUDDY,
            &Value::Null,
        )
        .err(),
        Some(ProtocolError::InvalidRequest)
    );
}

#[test]
fn prepare_raw_passthrough_does_not_materialize_lazy_value() {
    let huge_content = "x".repeat(64 * 1024);
    let raw_json = serde_json::to_vec(&json!({
        "model": "gpt-4o",
        "stream": true,
        "reasoning_effort": "high",
        "messages": [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": huge_content}
        ]
    }))
    .expect("serialize huge fixture");

    let request = RelayRequest::from_raw_chat(bytes::Bytes::from(raw_json), false, None, None)
        .expect("raw chat payload should parse");
    assert_eq!(request.model().as_deref(), Some("gpt-4o"));
    assert!(request.stream);

    let raw = request.raw_chat().expect("raw_chat must be present");
    let effort_view = raw.effort_view();
    assert_eq!(effort_view["reasoning_effort"], "high");

    let target = test_target("gpt-4o-upstream");
    let prepared = prepare_raw_with_effort(
        raw.fields(),
        raw.raw_bytes().len(),
        &target,
        request.stream,
        &[],
        ChatDialect::NATIVE,
        &Value::Null,
    )
    .expect("raw prepare should succeed");
    assert!(
        !raw.is_materialized(),
        "native passthrough must not materialize lazy Value"
    );

    let wire: Value = serde_json::from_slice(&prepared.body).expect("valid wire JSON");
    assert_eq!(wire["model"], "gpt-4o-upstream");
    assert_eq!(wire["stream_options"]["include_usage"], true);

    // Explicitly calling try_body_value() materializes lazily on demand.
    let materialized = request
        .try_body_value()
        .expect("valid JSON should materialize");
    assert!(raw.is_materialized());
    assert_eq!(materialized["model"], "gpt-4o");
}

#[test]
fn raw_chat_try_body_value_returns_invalid_request_on_unmaterializable_json() {
    // 1) Out-of-range JSON number accepted by RawValue but rejected by serde_json::Value.
    let overflow_bytes = bytes::Bytes::from_static(
        br#"{"model":"m","messages":[{"role":"user","content":"hi","x":1e400}]}"#,
    );
    let overflow_request = RelayRequest::from_raw_chat(overflow_bytes, false, None, None)
        .expect("RawValue accepts out-of-range number at top level");
    assert_eq!(
        overflow_request.try_body_value(),
        Err(ProtocolError::InvalidRequest)
    );
    // Repeated calls reuse the cached failure without panicking.
    assert_eq!(
        overflow_request.try_body_value(),
        Err(ProtocolError::InvalidRequest)
    );

    // 2) Deeply nested JSON (>128 levels) accepted by RawValue but rejected by serde_json::Value.
    let depth = 200;
    let mut nested = String::with_capacity(depth * 2 + 64);
    nested.push_str(r#"{"model":"m","messages":[{"role":"user","content":"hi"}],"deep":"#);
    for _ in 0..depth {
        nested.push('[');
    }
    nested.push('0');
    for _ in 0..depth {
        nested.push(']');
    }
    nested.push('}');
    let deep_request = RelayRequest::from_raw_chat(bytes::Bytes::from(nested), false, None, None)
        .expect("RawValue accepts deep nesting without panicking");
    assert_eq!(
        deep_request.try_body_value(),
        Err(ProtocolError::InvalidRequest)
    );
}
