//! OpenKodo subscription quota (`/api/plugin/usage`).
//!
//! The vendor's plugin endpoint reports three percentage windows on the
//! caller's account:
//!
//! ```text
//! GET /api/plugin/usage
//! Authorization: Bearer ok_live_...
//! ```
//!
//! `window_5h_used_pct` and `window_7d_used_pct` are fixed blocks counted from
//! the plan period start, resetting at `resets_5h_at` / `resets_7d_at`;
//! `plan_used_pct` is the whole monthly plan and resets at `period_end`.
//! `credits_*_micros` are plan-internal credits, not a dollar balance, so they
//! are deliberately not mapped to `Balance`. The month length is approximated
//! as 30 days like every other monthly quota window.

use jiff::Timestamp;

use super::KeyQuota;
use super::QuotaWindow;

pub(super) fn parse_openkodo_quota(body: &str) -> Option<KeyQuota> {
    #[derive(serde::Deserialize)]
    struct Response {
        plan: Option<String>,
        plan_used_pct: Option<f64>,
        window_5h_used_pct: Option<f64>,
        window_7d_used_pct: Option<f64>,
        resets_5h_at: Option<String>,
        resets_7d_at: Option<String>,
        period_end: Option<String>,
        email: Option<String>,
    }
    let response: Response = serde_json::from_str(body).ok()?;
    let period_end = parse_timestamp(response.period_end.as_deref());
    let windows = [
        (
            "5h",
            response.window_5h_used_pct,
            parse_timestamp(response.resets_5h_at.as_deref()),
            300,
        ),
        (
            "7d",
            response.window_7d_used_pct,
            parse_timestamp(response.resets_7d_at.as_deref()),
            7 * 1440,
        ),
        ("本月", response.plan_used_pct, period_end, 30 * 1440),
    ]
    .into_iter()
    .filter_map(|(name, used_pct, resets_at, period_minutes)| {
        let used_pct = used_pct?.clamp(0., 100.);
        Some(QuotaWindow {
            name: name.to_string(),
            used_pct,
            resets_at,
            period_minutes: Some(period_minutes),
            total: None,
            used: None,
        })
    })
    .collect::<Vec<_>>();
    if windows.is_empty() {
        return None;
    }
    Some(KeyQuota {
        windows,
        balance: None,
        plan: non_empty(response.plan),
        details: Vec::new(),
        active_until: period_end,
        codex_resets: None,
        account_email: non_empty(response.email),
    })
}

fn parse_timestamp(text: Option<&str>) -> Option<Timestamp> {
    text.and_then(|text| text.parse().ok())
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.filter(|text| !text.trim().is_empty())
}
