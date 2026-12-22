use cardinal::protocol::ProtocolId::{AnthropicMessages, OpenAiChat, OpenAiResponses};
use cardinal::protocol::{
    self, ProtocolId, anthropic_messages::StreamDecoder, sse::Frame, usage::UsageCounts,
};
use cardinal::{billing, translation};
use cardinal_api::store::ModelPrice;
use serde_json::{Value, json};

fn both(protocol: ProtocolId, usage: Value) -> Option<UsageCounts> {
    let mut body = match protocol {
        OpenAiChat => {
            json!({"choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]})
        }
        AnthropicMessages => {
            json!({"type":"message","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn"})
        }
        OpenAiResponses => {
            json!({"status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"ok"}]}]})
        }
        _ => unreachable!(),
    };
    body["usage"] = usage;
    let raw = serde_json::to_vec(&body).unwrap();
    let direct = protocol::parse_json(protocol, &raw, None).unwrap().usage;
    let dialect = translation::for_protocol(protocol).unwrap();
    let translated = (dialect.response_to_ir)(&raw, None).unwrap().usage;
    assert_eq!(direct, translated, "{body}");
    direct
}

fn charge(protocol: ProtocolId, usage: Option<UsageCounts>) -> Option<i64> {
    let price = ModelPrice {
        input_usd: 2.0,
        output_usd: 10.0,
        cache_read_usd: 1.0,
        cache_write_usd: 3.0,
        cache_write_1h_usd: Some(6.0),
        tiers: vec![],
    };
    let certainty = billing::certainty(usage.is_some(), protocol);
    let counts = usage.unwrap_or_default();
    let cost = price.cost_split(
        counts.input_tokens as i64,
        counts.output_tokens as i64,
        counts.cached_input_tokens.unwrap_or_default() as i64,
        counts.cache_creation_input_tokens.unwrap_or_default() as i64,
        counts.cache_creation_1h_input_tokens.unwrap_or_default() as i64,
    );
    billing::attempt_charge(Some(cost), certainty, 10_000)
}

#[test]
fn chat_preserves_aliases_precedence_and_explicit_false() {
    let mut usage = json!({"prompt_tokens":10,"completion_tokens":5,"prompt_cache_hit_tokens":4,
        "prompt_tokens_details":{"cached_tokens":2},"reasoning_tokens":1,
        "completion_tokens_details":{"reasoning_tokens":3,"reasoning_tokens_included":false}});
    let counts = both(OpenAiChat, usage.clone()).unwrap();
    assert_eq!(counts.cached_input_tokens, Some(4));
    assert_eq!(counts.reasoning_output_tokens, Some(3));
    assert_eq!(counts.reasoning_tokens_included, Some(false));
    usage["prompt_cache_hit_tokens"] = Value::Null;
    usage["completion_tokens_details"]["reasoning_tokens"] = json!("invalid");
    let counts = both(OpenAiChat, usage).unwrap();
    assert_eq!(counts.cached_input_tokens, Some(2));
    assert_eq!(counts.reasoning_output_tokens, Some(1));
}

#[test]
fn billing_openai_does_not_add_cached_or_reasoning_twice() {
    for (protocol, usage, included) in [
        (
            OpenAiChat,
            json!({"prompt_tokens":10,"completion_tokens":5,"prompt_cache_hit_tokens":4,"reasoning_tokens":3}),
            None,
        ),
        (
            OpenAiResponses,
            json!({"input_tokens":10,"output_tokens":5,"input_tokens_details":{"cached_tokens":4},"output_tokens_details":{"reasoning_tokens":3}}),
            Some(true),
        ),
    ] {
        let counts = both(protocol, usage).unwrap();
        assert_eq!(counts.reasoning_output_tokens, Some(3));
        assert_eq!(counts.reasoning_tokens_included, included);
        assert_eq!(counts.cached_input_tokens, Some(4));
        assert_eq!(charge(protocol, Some(counts)), Some(6 * 2 + 4 + 5 * 10));
    }
}

#[test]
fn billing_anthropic_partitions_cache_ttls_and_prefers_flat_total() {
    let mut usage = json!({"input_tokens":10,"output_tokens":5,"cache_read_input_tokens":4,
        "cache_creation":{"ephemeral_5m_input_tokens":2,"ephemeral_1h_input_tokens":3}});
    let counts = both(AnthropicMessages, usage.clone()).unwrap();
    assert_eq!(counts.input_tokens, 19);
    assert_eq!(counts.cache_creation_input_tokens, Some(5));
    assert_eq!(counts.cache_creation_1h_input_tokens, Some(3));
    assert_eq!(
        charge(AnthropicMessages, Some(counts)),
        Some(10 * 2 + 5 * 10 + 4 + 2 * 3 + 3 * 6)
    );
    usage["cache_creation_input_tokens"] = json!(7);
    assert_eq!(
        charge(AnthropicMessages, both(AnthropicMessages, usage)),
        Some(10 * 2 + 5 * 10 + 4 + 4 * 3 + 3 * 6)
    );
}

#[test]
fn billing_incomplete_or_overflow_is_unknown_not_free() {
    for protocol in [OpenAiChat, AnthropicMessages, OpenAiResponses] {
        let (input, output) = if protocol == OpenAiChat {
            ("prompt_tokens", "completion_tokens")
        } else {
            ("input_tokens", "output_tokens")
        };
        for usage in [
            json!({input:1}),
            json!({output:2}),
            json!({input:1,output:-1}),
            json!({"cache_read_input_tokens":4}),
        ] {
            assert_eq!(charge(protocol, both(protocol, usage)), None);
        }
        assert_eq!(
            charge(protocol, both(protocol, json!({input:0,output:0}))),
            Some(0)
        );
    }
    for usage in [
        json!({"input_tokens":u64::MAX,"output_tokens":0,"cache_read_input_tokens":1}),
        json!({"input_tokens":1,"output_tokens":0,"cache_creation_input_tokens":u64::MAX}),
        json!({"input_tokens":0,"output_tokens":0,"cache_creation":{"ephemeral_5m_input_tokens":u64::MAX,"ephemeral_1h_input_tokens":1}}),
    ] {
        assert_eq!(both(AnthropicMessages, usage), None);
    }
}

#[test]
fn anthropic_stream_combines_start_with_cumulative_output() {
    let mut decoder = StreamDecoder::new();
    let frame = |data: Value| Frame {
        event: None,
        id: None,
        data: data.to_string(),
    };
    decoder.observe(&frame(json!({"type":"message_start","message":{"usage":{"input_tokens":10,"cache_creation":{"ephemeral_1h_input_tokens":3}}}}))).unwrap();
    assert_eq!(decoder.usage(), None);
    for output in [2, 5] {
        decoder
            .observe(&frame(
                json!({"type":"message_delta","usage":{"output_tokens":output}}),
            ))
            .unwrap();
        let counts = decoder.usage().unwrap();
        assert_eq!((counts.input_tokens, counts.output_tokens), (13, output));
        assert_eq!(counts.cache_creation_1h_input_tokens, Some(3));
    }
}
