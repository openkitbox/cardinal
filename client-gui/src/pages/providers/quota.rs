//! Quota view models and their rendering: the vendor-probed plan windows
//! shown on an account card (meter: window name + reset countdown above the
//! bar; one full-width meter per row). The bar shows the REMAINING share
//! (full = healthy), band-colored by the used share. The prepaid balance
//! view lives in the `balance` module and is carried here as part of the
//! key's reading.
//!
//! Windows spanning a week or more (weekly / monthly) also render a cumulative
//! trend chart under their meter (drawn by the `trend` module), headed by the
//! used share and, when the vendor reports one, the amount spent. The
//! projection needs only the current used share and the elapsed fraction;
//! history shapes the curve, never the forecast, so a freshly deployed
//! gateway shows the full diagonal alone while its series fills in.

use std::rc::Rc;

use gpui::prelude::FluentBuilder;
use gpui::{App, Div, IntoElement, ParentElement, Styled, px, relative};
use gpui_kit::component::ActiveTheme;
use gpui_kit::component::button::Button;
use jiff::{SignedDuration, Timestamp};

use crate::gateway_client::{OpenaiResetCredit, OpenaiResetDetails};
use cardinal_api::quota::{CodexResetSummary, KeyQuota, QuotaWindow};
use cardinal_api::store::{BalanceHistoryPoint, QuotaHistoryPoint};

use super::balance::BalanceView;
use super::trend;
use super::trend::{Trend, TrendPoint, short_date};

/// Trend charts are drawn for windows at least this long: daily samples are
/// meaningless for the rolling 5-hour window (it resets several times a day).
const TREND_MIN_PERIOD_MINUTES: i64 = 7 * 1440;

/// Severity band of a quota meter, from the usage percentage: <70% green,
/// 70–<90% yellow, ≥90% red.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum QuotaBand {
    Ok,
    Warn,
    Full,
}

impl QuotaBand {
    pub(super) fn from_pct(used_pct: f64) -> Self {
        if used_pct >= 90. {
            QuotaBand::Full
        } else if used_pct >= 70. {
            QuotaBand::Warn
        } else {
            QuotaBand::Ok
        }
    }
}

/// One quota window of a vendor plan as rendered on a card (converted from
/// the gateway's probed reading).
#[derive(Clone, Debug)]
pub(super) struct QuotaWindowView {
    /// Display name from the probe ("5h", "本周").
    name: String,
    /// Share of the window already used, 0–100.
    used_pct: f64,
    /// When the window resets, when the vendor says so.
    resets_at: Option<Timestamp>,
    /// Approximate window length in minutes (sort key, and the trend chart's
    /// x-axis span). `None` in snapshots written before the field existed.
    period_minutes: Option<i64>,
    /// Amount already spent in this window, display-ready ("$0.04"), when the
    /// vendor reports one. Shown beside the used share on the trend line.
    used: Option<String>,
    /// The window's full allowance ("2650"), when the vendor reports one. The
    /// meter header shows "remaining / total" from it.
    total: Option<String>,

    /// Probe samples recorded for this window name, oldest first — all of the
    /// gateway's 35-day series, including a previous window's points; the
    /// chart trims them to the current window.
    history: Vec<(Timestamp, f64)>,
}

impl QuotaWindowView {
    fn band(&self) -> QuotaBand {
        QuotaBand::from_pct(self.used_pct)
    }

    fn new(window: QuotaWindow, history: Vec<(Timestamp, f64)>) -> Self {
        Self {
            name: window.name,
            used_pct: window.used_pct,
            resets_at: window.resets_at,
            period_minutes: window.period_minutes,
            used: window.used,
            total: window.total,
            history,
        }
    }
}

/// A key's quota section: plan windows and/or a prepaid balance, plus when
/// the reading was probed. The reading comes from the stored snapshot on
/// page load and from a live vendor probe on refresh; a key with neither
/// renders no quota section at all.
#[derive(Clone, Debug)]
pub(super) struct KeyQuotaView {
    pub(super) windows: Vec<QuotaWindowView>,
    pub(super) balance: Option<BalanceView>,
    /// OpenAI Codex reset credits from the gateway's typed quota view.
    pub(super) codex_resets: Option<CodexResetSummaryView>,
    /// The vendor's name for the account's plan ("Pro"), when it names one.
    /// Rendered beside the account on the credential row, not here.
    pub(super) plan: Option<String>,
    /// Display-ready info lines (plan, expiry, usage counters).
    pub(super) details: Vec<String>,
    /// When a Codex subscription is valid until. A refresh replaces this with
    /// its own reading instead of keeping the previous value; `None` hides the
    /// card line entirely.
    pub(super) active_until: Option<Timestamp>,
    /// When this reading was probed (snapshot time; a live refresh stamps now).
    pub(super) probed_at: Timestamp,
}

pub(crate) type CodexResetSummaryView = CodexResetSummary;
type CodexResetView = cardinal_api::quota::CodexResetDisplay;

impl KeyQuotaView {
    /// Build the view from a reading plus the gateway's recorded samples for
    /// this key: quota samples (grouped by window name) and the current
    /// balance segment. Empty slices are fine — the charts then show the
    /// current point and the projection alone.
    pub(super) fn new(
        quota: KeyQuota,
        probed_at: Timestamp,
        history: &[QuotaHistoryPoint],
        balance_history: &[BalanceHistoryPoint],
    ) -> Self {
        let KeyQuota {
            windows,
            balance,
            codex_resets,
            plan,
            details,
            active_until,
        } = quota;
        let mut by_window: std::collections::HashMap<&str, Vec<(Timestamp, f64)>> =
            std::collections::HashMap::new();
        for point in history {
            by_window
                .entry(point.window_name.as_str())
                .or_default()
                .push((point.probed_at, point.used_pct));
        }
        // A non-finite amount (vendor garbage) is no reading at all.
        let reading = balance.filter(|balance| balance.amount.is_finite());
        Self {
            windows: windows
                .into_iter()
                .map(|window| {
                    let history = by_window
                        .get(window.name.as_str())
                        .cloned()
                        .unwrap_or_default();
                    QuotaWindowView::new(window, history)
                })
                .collect(),
            balance: reading.map(|balance| BalanceView::new(balance, balance_history, probed_at)),
            codex_resets,
            plan,
            details,
            active_until,
            probed_at,
        }
    }

    /// Replace the readings with a live probe, keeping each window's recorded
    /// history and the balance segment (the live endpoint returns no series;
    /// a window or balance that was not present before starts its series now).
    pub(super) fn live(self, quota: KeyQuota, probed_at: Timestamp) -> Self {
        let KeyQuota {
            windows,
            balance,
            codex_resets,
            plan,
            details,
            active_until,
        } = quota;
        let mut histories: std::collections::HashMap<String, Vec<(Timestamp, f64)>> = self
            .windows
            .into_iter()
            .map(|window| (window.name, window.history))
            .collect();
        let reading = balance.filter(|balance| balance.amount.is_finite());
        // The live endpoint returns no balance series, so a replaced reading
        // starts a fresh segment; a missing one clears the view.
        let balance = match (self.balance, reading) {
            (Some(previous), Some(balance)) => Some(previous.live(balance, probed_at)),
            (None, Some(balance)) => Some(BalanceView::new(balance, &[], probed_at)),
            (_, None) => None,
        };
        Self {
            windows: windows
                .into_iter()
                .map(|window| {
                    let history = histories.remove(&window.name).unwrap_or_default();
                    QuotaWindowView::new(window, history)
                })
                .collect(),
            balance,
            codex_resets,
            plan,
            details,
            active_until,
            probed_at,
        }
    }
}

/// One-line digest of a key's quota for the compact list table: every probed
/// window as `name used%`, plus the balance amount when the vendor reports a
/// prepaid balance. Pure over the view model and built only at this render
/// boundary; the meters, trend charts and reset actions stay in the card view.
pub(super) fn quota_summary(quota: &KeyQuotaView) -> String {
    let mut parts: Vec<String> = quota
        .windows
        .iter()
        .map(|window| format!("{} {:.0}%", window.name, window.used_pct))
        .collect();
    if let Some(text) = quota.balance.as_ref().map(BalanceView::balance_text) {
        parts.push(format!("余额 {text}"));
    }
    if parts.is_empty() {
        "—".to_string()
    } else {
        parts.join(" · ")
    }
}

/// Available credits are the only actionable rows. Missing expiry sorts after
/// dated credits; equal values retain the upstream order for stable cards.
pub(super) fn available_codex_resets(summary: &CodexResetSummaryView) -> Vec<&CodexResetView> {
    let mut credits: Vec<&CodexResetView> = summary
        .credits
        .iter()
        .filter(|credit| credit.status == "available")
        .collect();
    credits.sort_by(|left, right| codex_expiry_cmp(left.expires_at, right.expires_at));
    credits
}

/// Keep the authoritative count visible even when the detail list is stale.
pub(super) fn codex_reset_row_visible(
    summary: Option<&CodexResetSummaryView>,
    retry_available: bool,
) -> bool {
    retry_available || summary.is_some_and(|summary| summary.available_count > 0)
}

/// Whether the row should render an actionable consume/retry button.
pub(super) fn codex_reset_action_available(
    summary: Option<&CodexResetSummaryView>,
    retry_available: bool,
) -> bool {
    retry_available || summary.is_some_and(|summary| summary.available_count > 0)
}

/// Choose the same available credit ordering used by the stored quota card.
/// The reset endpoint returns the id needed to consume it, while the stored
/// snapshot deliberately does not; keeping the ordering here avoids selecting
/// a different card in the confirmation flow.
pub(super) fn earliest_codex_reset_details(
    details: &OpenaiResetDetails,
) -> Option<&OpenaiResetCredit> {
    details
        .credits
        .iter()
        .filter(|credit| credit.status == "available")
        .min_by_key(|credit| codex_expiry_key(credit.expires_at))
}

fn codex_expiry_key(expiry: Option<Timestamp>) -> (bool, Option<Timestamp>) {
    (expiry.is_none(), expiry)
}

fn codex_expiry_cmp(left: Option<Timestamp>, right: Option<Timestamp>) -> std::cmp::Ordering {
    codex_expiry_key(left).cmp(&codex_expiry_key(right))
}

/// Render the Codex reset-credit section. The caller owns the action callback;
/// this helper only displays gateway state and never performs I/O.
pub(super) fn codex_reset_row(
    summary: Option<&CodexResetSummaryView>,
    reset: impl FnOnce() -> Option<Button>,
    cx: &App,
) -> Div {
    let available = summary.map(available_codex_resets).unwrap_or_default();
    let mut details: Vec<gpui::AnyElement> = Vec::new();
    for credit in &available {
        let expiry = credit
            .expires_at
            .map(|date| {
                trend::display_datetime(date)
                    .strftime("%Y-%m-%d %H:%M")
                    .to_string()
            })
            .unwrap_or_else(|| "过期时间未知".to_string());
        let scope = credit.reset_type.as_deref().unwrap_or("全部限额窗口");
        let granted = credit
            .granted_at
            .map(|date| {
                trend::display_datetime(date)
                    .strftime("%Y-%m-%d %H:%M")
                    .to_string()
            })
            .unwrap_or_else(|| "发放时间未知".to_string());
        details.push(
            gpui::div()
                .text_size(px(11.))
                .text_color(cx.theme().muted_foreground)
                .child(format!("{scope} · 发放 {granted} · 过期 {expiry}"))
                .into_any_element(),
        );
    }
    gpui::div()
        .flex()
        .flex_col()
        .gap_1()
        .child(
            gpui::div()
                .flex()
                .items_center()
                .gap_2()
                .child(match summary {
                    Some(summary) => gpui::div()
                        .text_color(cx.theme().success)
                        .child(format!("可用重置 {} 次", summary.available_count)),
                    None => gpui::div()
                        .text_color(cx.theme().warning)
                        .child("重置卡操作未完成"),
                })
                .child(gpui::div().flex_1())
                .when_some(reset(), |this, button| this.child(button)),
        )
        .children(details)
}

/// Quota windows, one full-width meter per row: name + reset countdown above
/// the bar. The bar fill is the REMAINING share; long windows also carry a
/// cumulative trend chart under the bar.
pub(super) fn quota_row(windows: &[QuotaWindowView], probed_at: Timestamp, cx: &App) -> Div {
    gpui::div().flex().flex_col().gap_3().children(
        windows
            .iter()
            .map(|window| quota_meter(window, probed_at, cx)),
    )
}

/// The remaining amount of a window with a known total, from the total and the
/// remaining share. Whole amounts print without decimals ("2650" -> "1325"),
/// and a total that is not a plain number is shown unchanged.
fn remaining_amount(total: &str, remaining_pct: f64) -> String {
    let Some((prefix, amount, suffix)) = parse_amount(total) else {
        return total.to_string();
    };
    let left = amount * remaining_pct / 100.;
    if left.fract() == 0. {
        format!("{prefix}{left:.0}{suffix}")
    } else {
        format!("{prefix}{left:.2}{suffix}")
    }
}

/// Split a window total into its unit prefix, number and unit suffix.
fn parse_amount(total: &str) -> Option<(&str, f64, &str)> {
    let (prefix, digits) = total.split_at(total.find(|c: char| c.is_ascii_digit()).unwrap_or(0));
    let (num, suffix) = digits.split_at(
        digits
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(digits.len()),
    );
    let amount: f64 = num.parse().ok()?;
    Some((prefix, amount, suffix))
}

/// One window column: name + reset line, bar, trend (long windows).
fn quota_meter(window: &QuotaWindowView, probed_at: Timestamp, cx: &App) -> Div {
    let remaining = (100. - window.used_pct).clamp(0., 100.);
    let fill_color = match window.band() {
        QuotaBand::Ok => cx.theme().success,
        QuotaBand::Warn => cx.theme().warning,
        QuotaBand::Full => cx.theme().danger,
    };
    gpui::div()
        .w_full()
        .min_w_0()
        .flex()
        .flex_col()
        .gap_1()
        // Above the bar: window name left, "remaining / total" right when the
        // window has an allowance.
        .child(
            gpui::div()
                .flex()
                .items_center()
                .gap_2()
                .child(
                    gpui::div()
                        .text_size(px(12.))
                        .text_color(cx.theme().muted_foreground)
                        .child(window.name.clone()),
                )
                .child(gpui::div().flex_1())
                // A window with a known allowance reads "remaining / total".
                // Only the amount sits here: the reset line goes below the bar,
                // so a long name and a long amount never push the row wider
                // than the card.
                .when_some(window.total.as_deref(), |this, total| {
                    this.child(
                        gpui::div()
                            .flex_none()
                            .whitespace_nowrap()
                            .text_size(px(12.))
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .child(format!("{}/{total}", remaining_amount(total, remaining))),
                    )
                }),
        )
        // The bar: fill width = remaining share, band-colored by the used share.
        // 4px, same gauge as the overview card bars (usage.rs).
        .child(
            gpui::div()
                .h(px(4.))
                .rounded_full()
                .bg(cx.theme().muted)
                .child(
                    gpui::div()
                        .h_full()
                        .rounded_full()
                        .bg(fill_color)
                        .w(relative(remaining as f32 / 100.)),
                ),
        )
        // Below the bar: when the window resets, when the vendor says so.
        .child(
            gpui::div()
                .text_size(px(11.))
                .text_color(cx.theme().muted_foreground)
                .children(
                    window
                        .resets_at
                        .map(|resets_at| reset_line(resets_at, crate::time::now())),
                ),
        )
        // The cumulative trend + forecast (weekly / monthly only) follows the
        // reset line, so the reading hierarchy stays name → share → reset → shape.
        .children(trend_section(window, probed_at, cx))
}

// ---------- trend chart (cumulative series + straight-line forecast) ----------

/// The window's chart input. `None` when the window is too short to chart,
/// has no reset instant (nothing to project onto), or carries no period.
fn window_trend(window: &QuotaWindowView, probed_at: Timestamp) -> Option<Trend> {
    let end = window.resets_at?;
    let period = window.period_minutes?;
    if period < TREND_MIN_PERIOD_MINUTES {
        return None;
    }
    // `period` is an approximation (a vendor month is 28–31 days), so use
    // it only to locate the current cycle. The plotted cycle begins at the
    // first observed use within that cycle, not at the calculated reset
    // boundary. A sample-to-sample drop marks a renewal; otherwise the
    // first sample at or after the calculated boundary is the best observed
    // start of the current cycle.
    let cycle_start = end - SignedDuration::from_mins(period);
    let mut last_drop: Option<Timestamp> = None;
    let mut previous_pct: Option<f64> = None;
    for (at, pct) in &window.history {
        if previous_pct.is_some_and(|previous| *pct < previous) {
            last_drop = Some(*at);
        }
        previous_pct = Some(*pct);
    }
    let cycle_start = last_drop.unwrap_or(cycle_start);
    let start = window
        .history
        .iter()
        .find_map(|(at, _)| (*at >= cycle_start).then_some(*at))
        .unwrap_or_else(|| probed_at.max(cycle_start).min(end));
    if end <= start {
        return None;
    }
    let now = probed_at.max(start).min(end);
    let span_seconds = (end - start).as_secs().max(1) as f64;
    let elapsed = (now - start).as_secs() as f64 / span_seconds;
    let forecast = ((now - start) >= SignedDuration::from_hours(1) && elapsed > 0.)
        .then(|| (window.used_pct / elapsed).min(999.));

    let mut points: Vec<TrendPoint> = window
        .history
        .iter()
        .filter(|(at, _)| *at >= start && *at <= now)
        .map(|(at, pct)| TrendPoint { at: *at, pct: *pct })
        .collect();
    if points.last().is_none_or(|point| point.at < now) {
        points.push(TrendPoint {
            at: now,
            pct: window.used_pct,
        });
    }

    let crossing = match forecast {
        Some(_) if window.used_pct >= 100. => Some(now),
        Some(projected) if projected > 100. => {
            let remaining = (end - now).as_secs() as f64;
            let share = ((100. - window.used_pct) / (projected - window.used_pct)).clamp(0., 1.);
            Some(now + SignedDuration::from_secs((remaining * share) as i64))
        }
        _ => None,
    };

    Some(Trend {
        start,
        end,
        now,
        used_pct: window.used_pct,
        points,
        forecast,
        crossing,
    })
}

/// The chart's two rows: a header (used share, the amount spent when the
/// vendor reports one, and the projection) and the canvas.
fn trend_section(window: &QuotaWindowView, probed_at: Timestamp, cx: &App) -> Option<Div> {
    let trend = Rc::new(window_trend(window, probed_at)?);
    let theme = cx.theme();
    let (forecast_text, forecast_color) = match trend.forecast {
        Some(projected) if projected > 100. => {
            let text = match trend.crossing {
                Some(at) => format!(
                    "预计 {projected:.0}% · {} 超额",
                    short_date(trend::display_datetime(at))
                ),
                None => format!("预计 {projected:.0}%"),
            };
            (text, theme.danger)
        }
        Some(projected) => (format!("预计 {projected:.0}%"), theme.muted_foreground),
        None => ("预计 —".to_string(), theme.muted_foreground),
    };

    // The amount spent sits beside the share: the vendor reports both for a
    // window whose allowance is money (Cursor's buckets), and the share alone
    // cannot say how much that is.
    let used_label = match &window.used {
        Some(used) => format!("用量 {:.0}% · {used}", trend.used_pct),
        None => format!("用量 {:.0}%", trend.used_pct),
    };
    let header = gpui::div()
        .flex()
        .items_center()
        .gap_1()
        .text_size(px(10.5))
        .child(
            gpui::div()
                .py_1()
                .text_color(theme.muted_foreground)
                .child(used_label),
        )
        .child(gpui::div().pt_0p5().flex_1())
        .child(gpui::div().text_color(forecast_color).child(forecast_text));

    Some(
        gpui::div()
            .flex()
            .flex_col()
            .flex_none()
            .child(header)
            .child(trend::chart(trend)),
    )
}

/// Reset line under a bar: "重置 21:40 · 4 小时后" when the reset is within
/// 24 hours, "重置 10月12日 17:40 · 2 天后" beyond that.
fn reset_line(resets_at: Timestamp, now: Timestamp) -> String {
    let until = resets_at - now;
    let local = trend::display_datetime(resets_at);
    let time = if until <= SignedDuration::from_hours(24) {
        format!("{:02}:{:02}", local.hour(), local.minute())
    } else {
        format!(
            "{}月{}日 {:02}:{:02}",
            local.month(),
            local.day(),
            local.hour(),
            local.minute()
        )
    };
    format!("重置 {time} · {}", until_label(until))
}

/// Countdown to the reset: "已到期" when past, then minutes / hours / days.
fn until_label(until: SignedDuration) -> String {
    if until <= SignedDuration::ZERO {
        "已到期".to_string()
    } else if until < SignedDuration::from_mins(90) {
        format!("{} 分钟后", (until.as_secs() / 60).max(1))
    } else if until < SignedDuration::from_hours(48) {
        format!("{} 小时后", (until.as_secs() / 60 + 59) / 60)
    } else {
        format!("{} 天后", (until.as_secs() / 3600 + 23) / 24)
    }
}
