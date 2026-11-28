//! Compatibility decisions for the public OpenAI Chat endpoint.

use crate::protocol::ProtocolId;
use crate::protocol::openai_chat::ChatDialect;
use serde_json::Value;

use super::{Capability, single_protocol};

/// Whether this row is the public OpenAI Platform API. Only that endpoint is
/// known to serve `/v1/responses` alongside Chat; a compatible server under a
/// different host is never assumed to have it.
pub(crate) fn is_public_api(provider_name: &str, base_url: &str) -> bool {
    provider_name == "openai"
        && reqwest::Url::parse(base_url.trim())
            .is_ok_and(|url| url.scheme() == "https" && url.host_str() == Some("api.openai.com"))
}

/// Responses wire fields for a configured service tier on the public API.
/// Static single-field slices; the kernel overrides any client value with these
/// literals and optional-field learning cannot strip a forced field.
pub(crate) const FORCED_FIELDS_FAST: &[(&str, &str)] = &[("service_tier", "\"priority\"")];
pub(crate) const FORCED_FIELDS_ULTRAFAST: &[(&str, &str)] = &[("service_tier", "\"ultrafast\"")];

/// A Chat row on the public API also advertises Responses, so a request that
/// needs the latter can select it without a second provider row.
pub(super) fn capabilities(
    row_protocol: &str,
    row_auth_scheme: &str,
    base: &str,
) -> Vec<Capability> {
    let mut caps = single_protocol(row_protocol, row_auth_scheme, base);
    if caps
        .first()
        .is_some_and(|cap| cap.protocol == ProtocolId::OpenAiChat)
    {
        let auth_scheme = caps[0].auth_scheme;
        caps.push(Capability {
            protocol: ProtocolId::OpenAiResponses,
            endpoint: format!("{base}/responses"),
            stream_endpoint: None,
            auth_scheme,
            claude_only: false,
        });
    }
    caps
}

/// Choose the wire dialect for one OpenAI Chat candidate.
///
/// This is deliberately limited to the ordinary `openai` provider. Codex has
/// its own Responses dialect and other OpenAI-compatible vendors must retain
/// their existing request fields.
pub(crate) fn chat_dialect(provider_name: &str, model: &str, body: &Value) -> ChatDialect {
    if super::provider_kind(provider_name).0 != "openai" || super::codex::is_codex(provider_name) {
        return ChatDialect::NATIVE;
    }
    let reasoning = is_reasoning_model(model);
    ChatDialect {
        max_completion_tokens_only: reasoning,
        omit_reasoning_sampling: reasoning && !explicit_reasoning_none(body),
        ..ChatDialect::NATIVE
    }
}

fn explicit_reasoning_none(body: &Value) -> bool {
    body.get("reasoning_effort")
        .and_then(Value::as_str)
        .is_some_and(|effort| effort == "none")
}

/// OpenAI's reasoning families: `o<digit>…` and `gpt-N…` for N >= 5.
fn is_reasoning_model(model: &str) -> bool {
    let model = model.trim().as_bytes();
    if model.len() >= 5 && model[..4].eq_ignore_ascii_case(b"gpt-") {
        let digits = &model[4..];
        let Some(first) = digits.first() else {
            return false;
        };
        if !first.is_ascii_digit() || *first == b'4' {
            return false;
        }
        let major =
            digits
                .iter()
                .take_while(|byte| byte.is_ascii_digit())
                .fold(0_u32, |major, byte| {
                    major
                        .saturating_mul(10)
                        .saturating_add(u32::from(*byte - b'0'))
                });
        return major >= 5;
    }
    model
        .first()
        .is_some_and(|byte| byte.eq_ignore_ascii_case(&b'o'))
        && model.get(1).is_some_and(u8::is_ascii_digit)
}
