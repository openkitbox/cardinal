//! The 动态 feed card: a page-agnostic strip of recent
//! relay attempts — in-flight ones on top, finished ones below. It reads only
//! the shared [`ActivityFeed`] entity (no ledger query, no page state), so it
//! mounts wherever a page wants it (the overview page owns it today).
//!
//! A row is either a live attempt (client dot, phase + bytes) or a settled one
//! (timestamp, status · duration · speed · tokens · 命中). In-flight attempts
//! never sink below a settled row, however long they run.
//!
//! The host page hands in the caller scope its own filter is on
//! ([`UsageScope`], the same vocabulary the usage queries speak), so the feed
//! shows the same clients the numbers above it do. An attempt whose caller is
//! unknown (a loopback call, or an event from a gateway that predates the
//! caller ids) matches only [`UsageScope::All`].

use std::borrow::Cow;
use std::time::Duration;

use gpui::{
    Animation, AnimationExt as _, App, Div, ElementId, Entity, Hsla, InteractiveElement,
    ParentElement, Styled, px,
};
use gpui_kit::component::{ActiveTheme, Theme};

use crate::gateway_client::UsageScope;
use cardinal_api::activity::{EndMetrics, EndStatus};

use crate::activity::{ActivityFeed, LiveAttempt, SettledAttempt, client_hue, named_client};

use super::card;

/// How many SETTLED rows the feed draws: the live block comes first and is
/// never trimmed, so the newest settled attempts fill what is left of this
/// budget — a live burst past it lengthens the card instead of hiding work.
///
/// Deliberately NOT the settled ring's cap: the ring retains far more than a
/// screenful so that filtering it by caller still has history to draw from
/// (see [`crate::activity::SETTLED_CAP`]). Trimming happens after the scope
/// filter, so a filtered feed shows that client's newest rows, not whatever
/// survived a global cap.
const FEED_LIMIT: usize = 17;

/// One row of the 动态 feed: an in-flight attempt (elapsed clock, client dot)
/// or a finished attempt (timestamp, status · duration · speed · tokens · 命中).
pub(crate) enum FeedRow {
    Live(LiveAttempt),
    Settled(SettledAttempt),
}

impl FeedRow {
    fn element_id(&self) -> ElementId {
        let (origin, seq) = match self {
            Self::Live(attempt) => (attempt.origin, attempt.seq),
            Self::Settled(attempt) => (attempt.origin, attempt.seq),
        };
        format!("activity-row-{origin}-{seq}").into()
    }
}

/// Whether an attempt by this caller belongs in a feed scoped that way. A
/// caller the event never named (`None`) is only in scope for
/// [`UsageScope::All`]: the filter asks for one client's traffic, and an
/// unattributed row is not known to be it.
fn in_scope(caller_key_id: Option<i64>, caller_user_id: Option<i64>, scope: UsageScope) -> bool {
    match scope {
        UsageScope::All => true,
        UsageScope::Key(id) => caller_key_id == Some(id),
        UsageScope::User(id) => caller_user_id == Some(id),
    }
}

/// The feed rows: in-flight attempts first (newest start first), then settled
/// attempts (newest settle first), the live block never trimmed. A live
/// attempt never sinks below a settled row, however long it runs. Only the
/// callers `scope` selects are shown.
pub(crate) fn feed_rows(feed: &ActivityFeed, scope: UsageScope) -> Vec<FeedRow> {
    // Newest start first, ordered by the monotonic `Instant` the attempt
    // recorded — exact, unlike a wall clock derived from an elapsed reading,
    // which moves between comparisons. The borrows sort first, so each snapshot
    // is cloned once, already in order.
    let mut live: Vec<&LiveAttempt> = feed
        .live()
        .filter(|attempt| in_scope(attempt.caller_key_id, attempt.caller_user_id, scope))
        .collect();
    live.sort_by_key(|attempt| std::cmp::Reverse(attempt.started));
    let mut rows: Vec<FeedRow> = live
        .into_iter()
        .map(|attempt| FeedRow::Live(attempt.clone()))
        .collect();
    // Settled rows already come newest first from the ring. The scope filter
    // runs BEFORE the cap, so the limit trims this caller's own tail rather
    // than being spent on rows that belong to other clients. The cap trims
    // the settled tail only, so in-flight rows are never hidden: a burst past
    // `FEED_LIMIT` lengthens the card instead of dropping live work.
    rows.extend(
        feed.settled()
            .filter(|attempt| in_scope(attempt.caller_key_id, attempt.caller_user_id, scope))
            .take(FEED_LIMIT.saturating_sub(rows.len()))
            .cloned()
            .map(FeedRow::Settled),
    );
    rows
}

/// Whether the feed has any in-flight attempt in `scope` — the arm condition
/// for the overview's elapsed-label ticker. Borrows only (no snapshot clone).
pub(crate) fn has_live_rows(feed: &ActivityFeed, scope: UsageScope) -> bool {
    feed.live()
        .any(|attempt| in_scope(attempt.caller_key_id, attempt.caller_user_id, scope))
}

/// The 动态 feed card: in-flight attempts (client dot, phase + bytes) over the
/// newest settled attempts (timestamp, status · duration · speed · tokens ·
/// 命中), most recent
/// first, the settled rows capped by [`FEED_LIMIT`] and every row filtered to
/// `scope`'s callers. Renders even when empty — a quiet "暂无请求" line keeps
/// the section's place in the layout.
pub(crate) fn feed_card(feed: &Entity<ActivityFeed>, scope: UsageScope, cx: &App) -> Div {
    let theme = cx.theme();
    let rows = feed_rows(feed.read(cx), scope);
    let mut body = gpui::div().flex().flex_col();
    if rows.is_empty() {
        body = body.child(
            gpui::div()
                .h(px(26.))
                .flex()
                .items_center()
                .px(px(4.))
                .text_size(px(11.))
                .text_color(theme.muted_foreground)
                .child("暂无请求"),
        );
    } else {
        for row in &rows {
            let id = row.element_id();
            let animation_id: ElementId = format!("activity-row-fade-{id}").into();
            let row = feed_row(row, cx).id(id).with_animation(
                animation_id,
                Animation::new(Duration::from_millis(120)),
                |row, progress| row.opacity(progress),
            );
            body = body.child(row);
        }
    }
    // The body is the card's only child — no header row.
    card(cx).p_3().child(body)
}

/// One compact line: `HH:MM:SS` · client dot+name · route · 推理 badge ·
/// 供应商 (`account/model`) · meta · status. In-flight rows show the phase +
/// bytes, settled rows the duration · speed · tokens · 命中 with `ok` /
/// `err(429)` last — the color carries the state (muted = ok, danger = error),
/// no background blocks.
fn feed_row(row: &FeedRow, cx: &App) -> Div {
    let theme = cx.theme();
    match row {
        FeedRow::Live(attempt) => {
            let name = named_client(attempt.agent.as_deref(), attempt.caller.as_deref());
            // Full alpha: the overview page has no animation beat, so a live client's
            // dot is steady rather than breathing.
            let dot = client_hue(&name);
            let elapsed = humanize_elapsed(attempt.started.elapsed());
            let mut meta = attempt.phase().to_string();
            if attempt.streaming {
                meta = format!(
                    "{meta} · {}B",
                    crate::fmt::humanize_count(attempt.bytes as i64)
                );
            }
            feed_line(
                theme,
                FeedLine {
                    time: elapsed,
                    dot,
                    name,
                    route: route_of(&attempt.client_model, attempt.route.as_deref()),
                    effort: effort_text(attempt.effort.as_deref()),
                    landing: crate::fmt::account_model(
                        attempt.account.as_deref(),
                        Some(attempt.served_model.as_str()),
                    ),
                    meta,
                    meta_color: theme.muted_foreground,
                },
            )
        }
        FeedRow::Settled(attempt) => {
            let name = named_client(attempt.agent.as_deref(), attempt.caller.as_deref());
            let dot = client_hue(&name);
            let (status, color) = match attempt.status {
                EndStatus::Ok => (Cow::Borrowed("ok"), theme.muted_foreground),
                EndStatus::Error => (error_label(attempt.metrics.http_status), theme.danger),
            };
            let time = stamp_of(attempt.settled_at);
            // Millisecond duration, like the requests page's total.
            let duration = humanize_ms(attempt.duration.as_millis().min(i32::MAX as u128) as i32);
            feed_line(
                theme,
                FeedLine {
                    time,
                    dot,
                    name,
                    route: route_of(&attempt.client_model, attempt.route.as_deref()),
                    effort: effort_text(attempt.effort.as_deref()),
                    landing: crate::fmt::account_model(
                        attempt.account.as_deref(),
                        Some(attempt.served_model.as_str()),
                    ),
                    meta: settled_meta(&status, &duration, &attempt.metrics),
                    meta_color: color,
                },
            )
        }
    }
}

/// The route column: the route alias when the client hit a route, else the
/// model id the client sent (a direct call, `provider/model`).
fn route_of(client_model: &str, route: Option<&str>) -> String {
    route.unwrap_or(client_model).to_string()
}

/// The feed's 推理 text: the shared badge for a known level, `—` when the
/// client named none, and the level verbatim for a future one. GPUI text
/// elements own their strings, so the known badges and the dash borrow the
/// shared `'static` mapping; only an unknown level is copied at this boundary.
fn effort_text(effort: Option<&str>) -> Cow<'static, str> {
    match effort {
        Some(level) => match crate::fmt::effort_badge(level) {
            Some(badge) => Cow::Borrowed(badge),
            None => Cow::Owned(level.to_owned()),
        },
        None => Cow::Borrowed("—"),
    }
}

/// A failed row's status word: `err(429)` with the row's HTTP status, a bare
/// `err` when the End carried none (a publisher that predates the field).
fn error_label(http_status: Option<u16>) -> Cow<'static, str> {
    match http_status {
        Some(code) => Cow::Owned(format!("err({code})")),
        None => Cow::Borrowed("err"),
    }
}

/// The settled row's meta: `1.2s`, plus ` · 120 t/s` when the ledger carries a
/// decode window (the same [`crate::fmt::format_speed`] as the 请求 page's 速度
/// column, so the two agree), ` · 总/入/出/缓` when it carries tokens, and
/// ` · 命中 <rate>` with the same shared rate as the 请求 page's 命中 column.
/// The status word (`ok` / `err(429)`) stays LAST so every row ends on its
/// outcome. A non-streaming or untimed attempt has no window — the requests
/// page dashes it, the feed leaves it out.
fn settled_meta(status: &str, duration: &str, metrics: &EndMetrics) -> String {
    let mut meta = duration.to_owned();
    if crate::fmt::decode_window(metrics.output_tokens, metrics.total_ms, metrics.ttft_ms).is_some()
    {
        meta.push_str(" · ");
        meta.push_str(&crate::fmt::format_speed(
            metrics.output_tokens,
            metrics.total_ms,
            metrics.ttft_ms,
        ));
    }
    if let Some(tokens) = token_group(metrics) {
        meta.push_str(" · ");
        meta.push_str(&tokens);
        meta.push_str(" · 缓 ");
        meta.push_str(&crate::fmt::format_cache_hit_rate(
            crate::fmt::cache_hit_rate(metrics.input_tokens, metrics.cached_input_tokens),
        ));
    }
    meta.push_str(" · ");
    meta.push_str(status);
    meta
}

/// The token group `总2.6K 入2.3K 出385 缓0` — the ledger's split, compact
/// ([`crate::fmt::humanize_count_overview`]). 总 is `input + output`: the kernel's
/// `input_tokens` is the whole prompt with cache reads already inside it, so
/// nothing is double-counted; 缓 is that prompt's cache-read slice. None when
/// the attempt billed no tokens at all (a pre-response failure); a measured
/// zero reads `0`.
fn token_group(metrics: &EndMetrics) -> Option<String> {
    let input = metrics.input_tokens?;
    let output = metrics.output_tokens.unwrap_or(0);
    let cached = metrics.cached_input_tokens.unwrap_or(0);
    Some(format!(
        "{}/{}/{}/{}",
        crate::fmt::humanize_count_overview(input + output),
        crate::fmt::humanize_count_overview(input),
        crate::fmt::humanize_count_overview(output),
        crate::fmt::humanize_count_overview(cached),
    ))
}

/// One feed line's content (keeps feed_line under the argument limit — the
/// same consolidation as relay's AttemptStart).
struct FeedLine {
    time: String,
    dot: Hsla,
    name: String,
    route: String,
    /// The 推理 badge, mapped exactly like the 请求 page's 推理 column
    /// ([`crate::fmt::effort_badge`]) — `—` when the client named no effort.
    effort: Cow<'static, str>,
    /// The 供应商 cell: the account the attempt landed on and the upstream
    /// model it served (`cc/deepseek-v4.1-flash`) — rendered by the shared
    /// [`crate::fmt::account_model`], so the feed and the 请求 list agree.
    landing: String,
    meta: String,
    meta_color: Hsla,
}

/// The shared row layout for both feed row kinds.
fn feed_line(theme: &Theme, line: FeedLine) -> Div {
    gpui::div()
        .h(px(26.))
        .flex()
        .items_center()
        .gap(px(8.))
        .px(px(4.))
        .child(
            gpui::div()
                .w(px(84.))
                .flex_shrink_0()
                .truncate()
                .font_family("Menlo")
                .text_size(px(11.))
                .text_color(theme.muted_foreground)
                .child(line.time),
        )
        .child(
            gpui::div()
                .w(px(7.))
                .h(px(7.))
                .flex_shrink_0()
                .rounded_full()
                .bg(line.dot),
        )
        .child(
            gpui::div()
                .flex_shrink_0()
                .max_w(px(96.))
                .truncate()
                .text_size(px(11.))
                .text_color(theme.foreground)
                .child(line.name),
        )
        .child(
            gpui::div()
                .flex_shrink_0()
                .max_w(px(180.))
                .truncate()
                .font_family("Menlo")
                .text_size(px(11.))
                .text_color(theme.muted_foreground)
                .bg(theme.secondary)
                .rounded(px(5.))
                .px(px(5.))
                .child(line.route),
        )
        .child(
            gpui::div()
                .min_w(px(24.))
                .max_w(px(96.))
                .flex_shrink_0()
                .truncate()
                .px(px(4.))
                .text_size(px(11.))
                .text_color(theme.muted_foreground)
                .child(line.effort),
        )
        // The 供应商 cell — the account landed on and the upstream model served
        // (`cc/deepseek-v4.1-flash`) — takes the line's slack, so the meta sits
        // flush at the line's end. Ellipsized, never wrapped: a namespaced id is
        // wider than the line.
        .child(
            gpui::div()
                .flex_1()
                .min_w_0()
                .truncate()
                .text_size(px(11.))
                .text_color(theme.foreground)
                .child(line.landing),
        )
        .child(
            gpui::div()
                .flex_shrink_0()
                .truncate()
                .text_size(px(11.))
                .text_color(line.meta_color)
                .child(line.meta),
        )
}

/// The row's wall-clock stamp for a settled attempt: `HH:MM:SS` today, `昨天
/// HH:MM` yesterday, `MM-DD HH:MM` older — a settled row survives in memory
/// across days, so a bare clock would make a stale row read as fresh.
fn stamp_of(at: jiff::Timestamp) -> String {
    let zone = crate::ui_tz::display_tz();
    let local = at.to_zoned_datetime(zone.clone());
    let today = jiff::Timestamp::now().to_zoned_datetime(zone).date();
    if local.date() == today {
        local.strftime("%H:%M:%S").to_string()
    } else if local.date() == today.yesterday().unwrap_or(today) {
        format!("昨天 {}", local.strftime("%H:%M"))
    } else {
        local.strftime("%m-%d %H:%M").to_string()
    }
}

/// `3s` / `1:12` — an in-flight attempt's elapsed time.
fn humanize_elapsed(elapsed: std::time::Duration) -> String {
    let secs = elapsed.as_secs();
    if secs < 60 {
        format!("{secs}s")
    } else {
        format!("{}:{:02}", secs / 60, secs % 60)
    }
}

/// `1.2s` / `280ms` — a settled request's total duration.
fn humanize_ms(ms: i32) -> String {
    if ms >= 1000 {
        format!("{:.1}s", ms as f64 / 1000.)
    } else {
        format!("{ms}ms")
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::effort_text;

    #[test]
    fn effort_text_borrows_badges_and_owns_only_unknown_levels() {
        assert!(matches!(effort_text(None), Cow::Borrowed("—")));
        assert!(matches!(effort_text(Some("high")), Cow::Borrowed("H")));
        assert!(matches!(effort_text(Some("max")), Cow::Borrowed("MAX")));
        assert!(matches!(
            effort_text(Some("ultra")),
            Cow::Owned(ref level) if level == "ultra"
        ));
    }
}
