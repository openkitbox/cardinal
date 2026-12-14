//! Cross-protocol translation layer.
//!
//! Hub-and-spoke: each client dialect knows how to parse its request envelope
//! into the IR and how to rebuild its envelope from it; a from/to pair is
//! composed from the two adapters, so the behaviour cost is N+N rather than
//! N². Same-protocol calls never touch this module — they stay on the
//! byte-faithful pass-through path.
//!
//! beaver opens five directed pairs: Chat ↔ Anthropic Messages, Responses →
//! Chat, Responses → Anthropic Messages (the kimi arm routes every upstream
//! connection over Anthropic, so a Responses client on kimi needs this pair)
//! and Chat → Responses (an OpenAI-only upstream serving a Chat client; the
//! `responses_upstream` module owns that half). Kiro opens one more: Chat →
//! Kiro, an upstream-only dialect; Cursor the same: Chat → Cursor.

pub mod anthropic_messages;
pub mod cursor;
pub mod effort_clamp;
pub mod effort_dial;
pub mod gemini;
pub mod ir;
pub mod kiro;
pub mod openai_chat;
pub mod openai_responses;
pub mod responses_upstream;
pub mod stream;

use crate::protocol::ProtocolId;

/// Whether a request in the `from` dialect may be served by a provider row
/// speaking the `to` dialect via IR translation.
///
/// Identity pairs are always `false` (they take the pass-through path, never
/// the translation branch).
const OPENED: &[(ProtocolId, ProtocolId)] = &[
    (ProtocolId::OpenAiChat, ProtocolId::AnthropicMessages),
    (ProtocolId::AnthropicMessages, ProtocolId::OpenAiChat),
    (ProtocolId::OpenAiResponses, ProtocolId::OpenAiChat),
    (ProtocolId::OpenAiResponses, ProtocolId::AnthropicMessages),
    (ProtocolId::OpenAiChat, ProtocolId::OpenAiResponses),
    // Kiro is a translation target only: nothing serves Kiro's wire inbound,
    // so it never appears as the `from` side of a pair.
    (ProtocolId::OpenAiChat, ProtocolId::Kiro),
    // Cursor likewise: a target only, reached from Chat.
    (ProtocolId::OpenAiChat, ProtocolId::Cursor),
];

pub fn translatable(from: ProtocolId, to: ProtocolId) -> bool {
    if from == to {
        return false;
    }
    OPENED.contains(&(from, to))
}

/// The dialects that take part in generic translation. Gemini's upstream-only
/// adapter remains available through `for_protocol` for provider-scoped relay
/// paths, but native Gemini passthrough is not part of this matrix.
pub const MATRIX_DIALECTS: [ProtocolId; 5] = [
    ProtocolId::OpenAiChat,
    ProtocolId::AnthropicMessages,
    ProtocolId::OpenAiResponses,
    ProtocolId::Kiro,
    ProtocolId::Cursor,
];

/// Parse result: the IR plus structured notes on concepts that did not survive.
pub type Parsed<T> = Result<(T, Vec<&'static str>), crate::protocol::ProtocolError>;

/// Losses that make a translated candidate unsafe to send: opaque thinking
/// has no representation on a translated hop, and a dropped tool-result error
/// flag changes how the upstream reads the result. A thinking signature is
/// advisory: it authenticates its issuer's block and is meaningless to any
/// non-Anthropic target, while the thinking text itself still travels in the
/// IR (`IrPart::Thinking`), so a translated failover candidate must not be
/// rejected just because the client replayed a signed block.
pub(crate) const LOSS_THINKING_SIGNATURE: &str = "thinking.signature";
pub(crate) const LOSS_REDACTED_THINKING: &str = "redacted_thinking";
pub(crate) const LOSS_TOOL_RESULT_IS_ERROR: &str = "tool_result.is_error";

/// Whether a recorded conversion loss disqualifies a translated candidate.
pub(crate) fn is_critical_loss(label: &str) -> bool {
    matches!(label, LOSS_REDACTED_THINKING | LOSS_TOOL_RESULT_IS_ERROR)
}

/// The `response_to_ir` shape: body plus the served model's declared context window.
pub type ResponseToIr =
    fn(&[u8], Option<u64>) -> Result<ir::IrResponse, crate::protocol::ProtocolError>;

/// Protocol-neutral dialect surface used by the relay pipeline. Only dialects
/// whose adapters have shipped return a value.
///
/// `response_to_ir` takes the served model's declared context window, which the
/// Kiro dialect uses to estimate prompt tokens; every other dialect ignores it.
pub struct Dialect {
    pub to_ir: fn(&serde_json::Value, u64) -> Parsed<ir::IrRequest>,
    pub from_ir: fn(&ir::IrRequest, &str) -> Parsed<serde_json::Value>,
    pub emit_response_json: fn(&ir::IrResponse) -> Result<Vec<u8>, crate::protocol::ProtocolError>,
    pub response_to_ir: ResponseToIr,
}

pub fn for_protocol(protocol: ProtocolId) -> Option<Dialect> {
    match protocol {
        ProtocolId::OpenAiChat => Some(Dialect {
            to_ir: openai_chat::to_ir,
            from_ir: openai_chat::from_ir,
            emit_response_json: openai_chat::emit_response_json,
            response_to_ir: openai_chat::response_to_ir,
        }),
        ProtocolId::AnthropicMessages => Some(Dialect {
            to_ir: anthropic_messages::to_ir,
            from_ir: anthropic_messages::from_ir,
            emit_response_json: anthropic_messages::emit_response_json,
            response_to_ir: anthropic_messages::response_to_ir,
        }),
        // The client half (`to_ir`/`emit_response_json`) lives in
        // `openai_responses`; the upstream half (`from_ir`/`response_to_ir`)
        // in `responses_upstream`.
        ProtocolId::OpenAiResponses => Some(Dialect {
            to_ir: openai_responses::to_ir,
            from_ir: responses_upstream::from_ir,
            emit_response_json: openai_responses::emit_response_json,
            response_to_ir: responses_upstream::response_to_ir,
        }),
        // Gemini's ingress is native passthrough. The upstream adapter keeps
        // only the request renderer and response decoder; these client-side
        // halves fail closed if reached accidentally.
        ProtocolId::Gemini => Some(Dialect {
            to_ir: unsupported_to_ir,
            from_ir: gemini::from_ir,
            emit_response_json: unsupported_emit_response_json,
            response_to_ir: gemini::response_to_ir,
        }),
        // Embeddings is passthrough-only, and structurally so: a retrieval call
        // carries no conversation to put in the IR.
        ProtocolId::OpenAiEmbeddings => None,
        // Target-only dialect: `from_ir` renders the KAS session and
        // `response_to_ir` decodes its event stream, while the ingress half
        // refuses explicitly — nothing serves Kiro's wire.
        ProtocolId::Kiro => Some(Dialect {
            to_ir: kiro::to_ir,
            from_ir: kiro::from_ir,
            emit_response_json: kiro::emit_response_json,
            response_to_ir: kiro::response_to_ir,
        }),
        // Target-only as well: `from_ir` stages the Run's conversation and
        // `response_to_ir` decodes its Connect frames; the ingress half
        // refuses.
        ProtocolId::Cursor => Some(Dialect {
            to_ir: cursor::to_ir,
            from_ir: cursor::from_ir,
            emit_response_json: cursor::emit_response_json,
            response_to_ir: cursor::response_to_ir,
        }),
    }
}

fn unsupported_to_ir(_body: &serde_json::Value, _ceiling: u64) -> Parsed<ir::IrRequest> {
    Err(crate::protocol::ProtocolError::UnsupportedApi)
}

fn unsupported_emit_response_json(
    _response: &ir::IrResponse,
) -> Result<Vec<u8>, crate::protocol::ProtocolError> {
    Err(crate::protocol::ProtocolError::UnsupportedApi)
}

/// anyhow-flavored version of `for_protocol`: the relay loop can use `?` directly.
pub fn dialect(protocol: ProtocolId) -> Result<Dialect, crate::protocol::ProtocolError> {
    for_protocol(protocol).ok_or(crate::protocol::ProtocolError::UnsupportedApi)
}
