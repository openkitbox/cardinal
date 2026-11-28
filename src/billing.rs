//! Billing rules: rate resolution, cost-to-charge conversion, usage
//! certainty and admission. Pure functions only — no I/O, no database, no
//! global state; the relay and the settlement writer do the wiring.
//!
//! Units: money is integer micro-USD (`i64`, 1 USD = 1_000_000); rate
//! multipliers are integer basis points (`i64`, 10_000 = 1.0×). Admin-entered
//! amounts are decimal USD strings converted exactly by [`parse_usd`] (never
//! through a float) and rendered back by [`format_usd`]; rate multipliers
//! typed as decimals (`"1.25"`) go through [`parse_rate`] / [`format_rate`]
//! the same way.
//!
//! Rounding: the provider cost (USD float from `ModelPrice::cost_split`) is
//! *rounded* to micro-USD so float noise such as `3.0000000000000004e-6`
//! never adds a unit; the multiplied charge is *ceiled*, so whenever
//! cost > 0 and rate > 0 the charge is at least 1 micro-USD. Overcharging by
//! under one micro-USD is preferred to letting a paid call through for free.
//!
//! Certainty: [`UsageCertainty::Unknown`] is never treated as zero. Callers
//! do not charge an unknown attempt, but they must warn about it. There is
//! no stored "estimated" flag: a charge on estimated usage is recognisable
//! from the ledger row's upstream `protocol` (`'kiro'` or `'cursor'`).
//!
//! Division of labour with `billing::admission::refusal`: authentication decides whether an
//! identity is valid (key/user enabled, not expired); [`admit`] decides
//! whether a valid identity may spend on the requested model.

pub(crate) mod admission;

use crate::metering::UsageCertainty;
use crate::protocol::ProtocolId;
use crate::store::Principal;
pub use cardinal_api::billing::{
    MAX_RATE_BP, MICROUS_PER_USD, MICROUS_PER_USD_INT, UNIT_BP, credit_amount, effective_rate_bp,
    format_rate, format_usd, parse_rate, parse_usd,
};

/// Rows per ledger page when the client names no limit.
const DEFAULT_ENTRY_PAGE: i64 = 50;
/// Largest ledger page a client may request.
const MAX_ENTRY_PAGE: i64 = 500;

/// Effective rate multiplier: the user override wins over the group rate.
#[must_use]
pub fn rate_bp(principal: &Principal) -> i64 {
    effective_rate_bp(principal.user_rate_bp, principal.group_rate_bp)
}

/// Whether this identity pays for usage (rate > 0). Billed callers fail
/// closed on unpriced models and their outstanding requests are capped.
#[must_use]
pub fn is_billed(principal: &Principal) -> bool {
    rate_bp(principal) > 0
}

/// Page size of a ledger listing: the requested limit clamped to
/// `1..=500`, 50 when absent.
#[must_use]
pub fn entry_page_limit(requested: Option<i64>) -> i64 {
    requested
        .unwrap_or(DEFAULT_ENTRY_PAGE)
        .clamp(1, MAX_ENTRY_PAGE)
}

/// Convert a USD cost to micro-USD, rounding to the nearest unit. Returns
/// `None` for non-finite, negative or out-of-range values.
#[must_use]
pub fn cost_microus(cost_usd: f64) -> Option<i64> {
    if !cost_usd.is_finite() || cost_usd < 0.0 {
        return None;
    }
    let micro = (cost_usd * MICROUS_PER_USD).round();
    // `i64::MAX as f64` rounds up to 2^63, which is itself out of range.
    if micro >= i64::MAX as f64 {
        return None;
    }
    Some(micro as i64)
}

/// Amount to debit: `ceil(cost × rate / 10_000)`, saturating at `i64::MAX`.
/// Zero when either the cost or the rate is not positive.
#[must_use]
pub fn charge_microus(cost_microus: i64, rate_bp: i64) -> i64 {
    if cost_microus <= 0 || rate_bp <= 0 {
        return 0;
    }
    let product = i128::from(cost_microus) * i128::from(rate_bp);
    let charge = (product + UNIT_BP - 1) / UNIT_BP;
    i64::try_from(charge).unwrap_or(i64::MAX)
}

/// Amount to debit for one successful attempt, or `None` for "do not
/// charge": unknown usage, no cost (unpriced model), or a cost that cannot
/// be converted. Estimated usage (Kiro, Cursor) is charged like known usage.
/// A zero rate yields `Some(0)` — a charged-at-zero row, not an unbilled one.
#[must_use]
pub fn attempt_charge(
    cost_usd: Option<f64>,
    certainty: UsageCertainty,
    rate_bp: i64,
) -> Option<i64> {
    match certainty {
        UsageCertainty::Unknown => None,
        UsageCertainty::Known | UsageCertainty::Estimated => {
            let cost = cost_microus(cost_usd?)?;
            Some(charge_microus(cost, rate_bp))
        }
    }
}

/// How far the observed usage can be trusted. No usage is `Unknown`; Kiro
/// and Cursor are `Estimated` at the protocol level (Kiro's token counts are
/// local estimates, see `protocol::kiro`; a Cursor Run that reports nothing
/// inline falls back to the dashboard or an estimate).
/// Takes whether usage was observed rather than the counts themselves: the
/// non-streaming path holds `UsageCounts`, the streaming path its own
/// `StreamUsage` summary, and only presence matters here.
#[must_use]
pub fn certainty(usage_observed: bool, upstream: ProtocolId) -> UsageCertainty {
    if !usage_observed {
        return UsageCertainty::Unknown;
    }
    match upstream {
        // Cursor reports exact counts inline when a turn ends with them
        // (`#14`); a tool step has none, so its usage is reconciled from the
        // dashboard or estimated.
        // Classified at the protocol level as Estimated (plan D4).
        ProtocolId::Kiro | ProtocolId::Cursor => UsageCertainty::Estimated,
        ProtocolId::OpenAiChat
        | ProtocolId::OpenAiResponses
        | ProtocolId::AnthropicMessages
        | ProtocolId::Gemini
        | ProtocolId::OpenAiEmbeddings => UsageCertainty::Known,
    }
}

/// Why a valid identity may not spend on a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deny {
    InsufficientBalance,
    RouteNotAllowed,
    /// The key has spent its cumulative quota.
    KeyQuotaExhausted,
}

/// Whether an alias is allowed by all configured visibility scopes.
///
/// `None` inherits the parent scope, while an array is an exact-match
/// whitelist. Intersecting the scopes ensures a user or key can only narrow
/// the group permission.
#[must_use]
pub fn route_is_allowed(principal: &Principal, alias: &str) -> bool {
    fn scope_allows(scope: Option<&[String]>, alias: &str) -> bool {
        scope.is_none_or(|aliases| aliases.iter().any(|candidate| candidate == alias))
    }

    scope_allows(principal.group_route_aliases.as_deref(), alias)
        && scope_allows(principal.user_route_aliases.as_deref(), alias)
        && scope_allows(principal.key_route_aliases.as_deref(), alias)
}

impl Deny {
    /// HTTP status for the client response.
    #[must_use]
    pub fn status(self) -> u16 {
        match self {
            Deny::InsufficientBalance | Deny::KeyQuotaExhausted => 402,
            Deny::RouteNotAllowed => 403,
        }
    }

    /// Client-facing error message. `key_label` names the caller's key; the
    /// key itself never appears.
    #[must_use]
    pub fn message(self, key_label: &str) -> String {
        match self {
            Deny::InsufficientBalance => "insufficient balance; top up to continue".to_owned(),
            Deny::RouteNotAllowed => "this model is not available on your plan".to_owned(),
            Deny::KeyQuotaExhausted => {
                format!("the API key '{key_label}' has used up its quota")
            }
        }
    }
}

/// Decide whether `principal` may spend on `model` (the client-requested
/// route alias or `provider/model` direct string).
///
/// Order: route whitelist, key quota, balance — each earlier answer is the
/// more accurate one ("not available" beats "top up" for a model the plan
/// can never use; topping up does not lift a key's quota). A whitelist
/// matches exactly, so direct `provider/model` strings are refused unless
/// listed. The key quota applies whatever the rate; free users (rate 0)
/// skip only the balance check.
pub fn admit(principal: &Principal, model: &str) -> Result<(), Deny> {
    if !route_is_allowed(principal, model) {
        return Err(Deny::RouteNotAllowed);
    }
    if principal
        .key_quota_microus
        .is_some_and(|quota| principal.key_spent_microus >= quota)
    {
        return Err(Deny::KeyQuotaExhausted);
    }
    if is_billed(principal) && principal.balance_microus <= 0 {
        return Err(Deny::InsufficientBalance);
    }
    Ok(())
}

/// Whether candidates must carry a price. Billed users (rate > 0) fail
/// closed on unpriced models; free users and in-process calls (`None`) do
/// not need prices.
#[must_use]
pub fn needs_price(principal: Option<&Principal>) -> bool {
    principal.is_some_and(is_billed)
}
