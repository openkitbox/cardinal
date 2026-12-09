//! Shared quota vocabulary: plan windows, balances and balance-step rules.

use std::fmt;

use jiff::Timestamp;

/// One quota window of a vendor plan (e.g. a 5-hour token window or the
/// weekly window): how much of the allowance is spent and when it resets.
/// Serialize/Deserialize: readings persist as JSONB snapshots
/// (gateway_key_quota_snapshots) for the GUI's instant first paint.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct QuotaWindow {
    /// Display name ("5h", "本周").
    pub name: String,
    /// Share of the window already used, 0–100.
    pub used_pct: f64,
    /// When the window resets, when the vendor says so.
    pub resets_at: Option<Timestamp>,
    /// Approximate window length in minutes — a SORT KEY only (a month is not
    /// a fixed number of minutes), so cards render shortest period first
    /// regardless of which vendor/parser produced the reading. Snapshots
    /// written before this field existed read as `None` and sort last until
    /// the next probe rewrites them.
    #[serde(default)]
    pub period_minutes: Option<i64>,
    /// The window's full allowance ("$70.00") for a money-window (a credit
    /// pool), so the card can render "remaining / total" instead of a bare
    /// percent. Omit the unit when the window name already carries it.
    /// `None` for a window without a known total (e.g. a rate window's count
    /// is already folded into `used_pct`).
    #[serde(default)]
    pub total: Option<String>,
    /// The amount already spent ("$0.04"), display-ready, for a money-window
    /// whose vendor reports what was spent but not the window's own ceiling,
    /// so the card can show the amount beside the percent. `None` when the
    /// share already says everything (or `total` does).
    #[serde(default)]
    pub used: Option<String>,
}

/// A prepaid account balance: numeric amount plus its currency symbol.
/// The numeric amount feeds balance history; `Display` is the card text.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Balance {
    pub amount: f64,
    pub symbol: String,
}

impl fmt::Display for Balance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{:.2}", self.symbol, self.amount)
    }
}

/// What one key's vendor account reports: plan quota windows and/or a prepaid
/// balance. Either side may be empty when the vendor exposes neither.
///
/// Persisted as JSONB in `gateway_key_quota_snapshots`: evolution rule is
/// append-only fields carrying `#[serde(default)]` — anything stricter breaks
/// every stored snapshot row until the next successful probe rewrites it.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct KeyQuota {
    #[serde(default)]
    pub windows: Vec<QuotaWindow>,
    /// Prepaid balance as reported by the vendor (renders as "¥12.34").
    #[serde(default)]
    pub balance: Option<Balance>,
    /// The vendor's name for the plan the account is on ("Pro"), when it
    /// names one. A badge beside the account rather than a meter: it says
    /// which plan the windows below belong to. The Cursor probe fills it from
    /// the dashboard; Command Code fills it from the subscription's plan id.
    /// The sub2api relay keeps its plan, status and expiry as one
    /// composed details line, where the name alone would read as half a
    /// sentence.
    #[serde(default)]
    pub plan: Option<String>,
    /// Display-ready info lines beyond meters and balance (plan name, expiry,
    /// today's / lifetime usage), rendered verbatim in vendor order. Only
    /// the sub2api relay source fills them today.
    #[serde(default)]
    pub details: Vec<String>,
    /// Codex reset-credit details, when this is an OpenAI Codex account.
    /// The long-lived snapshot deliberately contains display data only; the
    /// upstream credit ids stay in the short-lived admin action response.
    #[serde(default)]
    pub codex_resets: Option<CodexResetSummary>,
    /// When the current subscription is valid until, as reported by the
    /// vendor (Codex or OpenCode Go OAuth). Not a renewal or quota reset date.
    #[serde(default)]
    pub active_until: Option<Timestamp>,
    /// The account's e-mail, when the vendor's account reading names one
    /// (Command Code's `whoami`). Identity decoration for the card, beside
    /// `plan`; a static key has no OAuth bundle to carry it, so it rides the
    /// reading that is already persisted per key.
    #[serde(default)]
    pub account_email: Option<String>,
}

/// Display-safe summary of the reset credits reported by ChatGPT WHAM.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct CodexResetSummary {
    /// The upstream's authoritative count. It must not be replaced by the
    /// length of `credits`, since the endpoint may paginate or omit entries.
    pub available_count: u32,
    #[serde(default)]
    pub credits: Vec<CodexResetDisplay>,
}

/// One reset credit without its secret-like upstream selection id.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct CodexResetDisplay {
    pub status: String,
    pub reset_type: Option<String>,
    pub granted_at: Option<Timestamp>,
    pub expires_at: Option<Timestamp>,
    pub title: Option<String>,
    pub description: Option<String>,
}

/// Readings closer than this (in currency units) are the same balance: the
/// vendors report to the cent, so sub-cent drift is rounding noise.
const TOPUP_EPSILON: f64 = 0.005;

/// How one balance reading relates to the previous recorded one.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum BalanceStep {
    /// Same balance as before (within [`TOPUP_EPSILON`]).
    Unchanged,
    /// The balance went down: spend, or an expired grant.
    Spent,
    /// A new balance segment starts: the first record (`topup: None`), or an
    /// increase (`topup: Some(delta)`) — a top-up or refund. Vendors expose no
    /// top-up events, so an increase is the only signal; when spend happened
    /// in the same probe interval the recorded top-up is a lower bound.
    Opened { topup: Option<f64> },
}

/// Classify the `next` reading against the `previous` recorded amount.
#[must_use]
pub fn classify(previous: Option<f64>, next: f64) -> BalanceStep {
    let Some(previous) = previous else {
        return BalanceStep::Opened { topup: None };
    };
    if (next - previous).abs() <= TOPUP_EPSILON {
        BalanceStep::Unchanged
    } else if next > previous {
        BalanceStep::Opened {
            topup: Some(next - previous),
        }
    } else {
        BalanceStep::Spent
    }
}
