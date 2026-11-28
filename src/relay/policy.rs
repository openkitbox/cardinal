//! Pure policy decisions: service tiers, reasoning effort, retry and call budgets.

use super::ProtocolId;
use super::failover;
use crate::capabilities;
use crate::openai_tier::OpenAiServiceTier;
use crate::protocol;
use crate::translation::ir::Effort;
use crate::upstream::transport;
use serde_json::Value;
use std::borrow::Cow;
/// Price key shared by admission and attempt for one candidate. Non-standard
/// tiers have their own price row; a missing variant must never bill at the
/// base price.
#[must_use]
pub(crate) fn service_tier_price_key(
    tier: OpenAiServiceTier,
    upstream_model: &str,
) -> Cow<'_, str> {
    tier.price_model(upstream_model)
}

/// Whether a configured tier may be sent to this exit. Only the public OpenAI
/// API and a Codex subscription can carry a non-standard tier, and only when
/// the candidate's model advertises (or universally allows) it.
#[must_use]
pub(super) fn service_tier_allowed(
    tier: OpenAiServiceTier,
    public_api: bool,
    codex_oauth: bool,
    supported: bool,
) -> bool {
    tier == OpenAiServiceTier::Standard || (supported && (public_api || codex_oauth))
}

/// Static forced-field slice for one (exit, tier) pair. `None` means a
/// non-standard tier on an upstream that cannot carry it; the candidate loop
/// drops that candidate before any attempt. Codex keeps its `store`/`stream`
/// pins on every tier, and the Responses kernel overrides any client value.
#[must_use]
pub(super) fn service_tier_forced(
    tier: OpenAiServiceTier,
    public_api: bool,
    codex_oauth: bool,
) -> Option<&'static [(&'static str, &'static str)]> {
    if codex_oauth {
        return Some(match tier {
            OpenAiServiceTier::Standard => capabilities::codex::FORCED_FIELDS,
            OpenAiServiceTier::Fast => capabilities::codex::FORCED_FIELDS_FAST,
            OpenAiServiceTier::Ultrafast => capabilities::codex::FORCED_FIELDS_ULTRAFAST,
        });
    }
    if public_api {
        return Some(match tier {
            OpenAiServiceTier::Standard => &[],
            OpenAiServiceTier::Fast => capabilities::openai::FORCED_FIELDS_FAST,
            OpenAiServiceTier::Ultrafast => capabilities::openai::FORCED_FIELDS_ULTRAFAST,
        });
    }
    (tier == OpenAiServiceTier::Standard).then_some(&[])
}
/// The reasoning effort the client asked for, read straight off the request
/// body (read-only — nothing is rewritten). The matrix: chat reads
/// `reasoning_effort` with `thinking.effort` (Kimi Code 2.x) as fallback;
/// responses reads `reasoning.effort`; anthropic maps
/// `thinking.budget_tokens` to a level (thinking must be enabled/adaptive — a
/// title request with effort but no thinking stays effortless) and lets
/// `output_config.effort` override it.
/// Levels normalize to low/medium/high/xhigh/max, explicit off to `off`;
/// None = no effort named.
pub fn extract_effort(protocol: ProtocolId, body: &Value) -> Option<String> {
    let name = |raw: &str| {
        Effort::parse_name(raw).map(|effort| match effort {
            Effort::None => "off".to_owned(),
            named => named.chat_name().to_owned(),
        })
    };
    match protocol {
        ProtocolId::OpenAiChat => body
            .get("reasoning_effort")
            .and_then(Value::as_str)
            .and_then(name)
            .or_else(|| {
                body.get("thinking")
                    .and_then(|t| t.get("effort"))
                    .and_then(Value::as_str)
                    .and_then(name)
            }),
        ProtocolId::OpenAiResponses => body
            .get("reasoning")
            .and_then(|r| r.get("effort"))
            .and_then(Value::as_str)
            .and_then(name),
        ProtocolId::AnthropicMessages => {
            let thinking = body.get("thinking")?;
            let kind = thinking.get("type").and_then(Value::as_str)?;
            if kind != "enabled" && kind != "adaptive" {
                return None;
            }
            let budgeted = thinking
                .get("budget_tokens")
                .and_then(Value::as_u64)
                .and_then(Effort::from_budget)
                .map(|effort| effort.chat_name().to_owned());
            // output_config (request-level or per-message) overrides the budget.
            let configured = body
                .get("output_config")
                .and_then(|oc| oc.get("effort"))
                .and_then(Value::as_str)
                .and_then(name)
                .or_else(|| {
                    body.get("messages")?
                        .as_array()?
                        .iter()
                        .rev()
                        .find_map(|message| {
                            message
                                .get("output_config")?
                                .get("effort")
                                .and_then(Value::as_str)
                                .and_then(name)
                        })
                });
            configured.or(budgeted)
        }
        // Neither carries an effort dial: Gemini's effort lives in
        // `generationConfig`, and a retrieval call generates nothing at all.
        // Kiro and Cursor never arrive inbound — translation targets only.
        ProtocolId::Gemini
        | ProtocolId::OpenAiEmbeddings
        | ProtocolId::Kiro
        | ProtocolId::Cursor => None,
    }
}
/// In-place retries of the last candidate never pause longer than this.
pub(super) const MAX_RETRY_PAUSE: std::time::Duration = std::time::Duration::from_secs(8);

/// Codex can emit a pre-commit failed terminal while the connection itself is
/// still unhealthy. Give the same request one fresh-connection retry.
pub(super) const CODEX_FAILED_TERMINAL_RETRY_DELAY: std::time::Duration =
    std::time::Duration::from_secs(1);

/// Whether a failed streaming Codex attempt has enough budget for its one
/// fresh-connection replay. Keeping this decision pure makes the narrow retry
/// contract explicit and leaves the dispatch loop responsible only for waiting
/// and carrying the retry state.
pub(super) fn codex_failed_terminal_retry_eligible(
    is_codex: bool,
    is_streaming: bool,
    already_retried: bool,
    error: &failover::AttemptError,
    remaining: std::time::Duration,
) -> bool {
    is_codex
        && is_streaming
        && !already_retried
        && remaining >= CODEX_FAILED_TERMINAL_RETRY_DELAY
        && matches!(
            error,
            failover::AttemptError::UpstreamTerminal(protocol::Terminal::Failed)
        )
}

/// Whole-call budget for a retrieval request. The transport's `total` is an
/// hour, sized for a long SSE stream; a retrieval call has no stream, a much
/// shorter natural ceiling (a vendor answers in seconds, a long batch in a
/// minute or two), and no reason to buy the relay's full retry ladder on a
/// silent upstream. Thirty seconds short of three minutes leaves the last
/// retry a usable slice of its opening deadline rather than starting an
/// attempt the budget would have to cut.
pub(super) const EMBEDDINGS_BUDGET: std::time::Duration = std::time::Duration::from_secs(150);

/// The dispatch budget for one client protocol: the shared transport budget,
/// except for the protocols whose call shape is bounded more tightly. The
/// relay's retry-pause check reads the same deadline, so the budget also ends
/// the retry ladder — a stuck retrieval fails as a recorded 504 instead of
/// spending an hour of attempts.
pub(super) fn call_budget(protocol: ProtocolId, limits: &transport::Limits) -> std::time::Duration {
    match protocol {
        ProtocolId::OpenAiEmbeddings => EMBEDDINGS_BUDGET.min(limits.total),
        _ => limits.total,
    }
}
