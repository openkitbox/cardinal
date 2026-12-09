//! Command Code account quota and billing period.
//!
//! Four account endpoints on the CLI backend (`https://api.commandcode.ai`,
//! never the `/provider` inference root, which carries no account data), all
//! authenticated with the same static key the Provider API uses:
//!
//! ```text
//! GET /v1/whoami?limits=1            -> { success, user:{id,...}, org:null | {id,...} }
//! GET /v1/billing/subscriptions      -> { success, data:{ planId, status,
//!                                                       currentPeriodStart, currentPeriodEnd } }
//! GET /v1/billing/credits            -> { credits:{ monthlyCredits, purchasedCredits, freeCredits },
//!                                         windowLimits:{ fiveHour:{ used, cap, resetAt },
//!                                                        weekly:{ used, cap, resetAt } },
//!                                         sandboxAccess, sandboxMinutes }
//! GET /v1/usage/summary?since=<start> -> { totalCost, totalCount, periodBasis, periodStart }
//! ```
//!
//! Field names and envelopes were taken from a live response (2026-12-09):
//! `windowLimits` is a **sibling** of `credits`, the plan id lives on the
//! subscription (not on `credits`), and `monthlyCredits` is the amount *left*
//! of the plan pool. `org` is null for a personal account, in which case every
//! `orgId` parameter is omitted.
//!
//! The monthly pool is derived, not copied: `totalCost + remaining` is the
//! vendor's own spend plus its own remainder. There is deliberately no plan
//! price table — a hardcoded copy would drift away from the vendor's pricing
//! and silently misreport headroom.
//!
//! Quota is decorative: any failure returns `None` and is logged without the
//! credential or the answer body.

use std::time::Instant;

use jiff::Timestamp;
use serde_json::Value;

use crate::upstream::Dns;
use crate::upstream::ProxySpec;
use crate::upstream::transport::Transport;

use super::KeyQuota;
use super::QuotaWindow;
use super::endpoint::MAX_BODY;
use super::endpoint::PROBE_TIMEOUT;

const FIVE_HOUR_MINUTES: i64 = 300;
const WEEK_MINUTES: i64 = 7 * 1440;

/// How a plan's monthly pool is denominated. On Go / GOAT / Pro the vendor's
/// "credits" are usage-value units: one credit buys $1 of usage on a
/// full-allowance model but more on a lower-allowance one, so the 70 credits
/// of a GOAT month are "up to $100 of usage", never $70 cash. The Max /
/// Ultra / Teams Pro plans are ordinary dollar pools (1 credit = $1 usage).
/// Showing a dollar sign on the first group would misreport the allowance.
#[derive(Clone, Copy, PartialEq)]
enum PoolUnit {
    Credits,
    Dollars,
}

impl PoolUnit {
    fn of(plan_id: Option<&str>) -> Self {
        let Some(plan_id) = plan_id else {
            return Self::Credits;
        };
        let plan_id = plan_id.to_ascii_lowercase().replace('_', "-");
        if ["individual-max", "individual-ultra", "teams-pro"]
            .iter()
            .any(|prefix| plan_id.starts_with(prefix))
        {
            Self::Dollars
        } else {
            Self::Credits
        }
    }

    fn format(self, amount: f64) -> String {
        match self {
            Self::Credits => format!("{amount:.2} credits"),
            Self::Dollars => format!("${amount:.2}"),
        }
    }
}
/// A subscription in one of these states owns a live billing period; any other
/// state (`canceled`, `past_due` is still live, …) leaves only the balance.
const ACTIVE_STATES: &[&str] = &["active", "trialing", "past_due"];

/// Probe one Command Code key's account: billing period from the subscription,
/// allowance and rate windows from the credits reading.
pub async fn fetch_commandcode_quota(
    key_id: i64,
    base_url: &str,
    api_key: &str,
    dns: Dns,
    transport: &Transport,
    proxy: Option<&ProxySpec>,
) -> Option<KeyQuota> {
    let origin = crate::capabilities::origin_of(base_url)?;
    let session = Session {
        key_id,
        origin: &origin,
        api_key,
        dns,
        transport,
        proxy,
    };
    let whoami = session.get("/v1/whoami?limits=1").await?;
    let org_id = org_id_of(&whoami);
    let email = email_of(&whoami);
    let plan = PlanRead::of(
        session
            .get(&with_org_id("/v1/billing/subscriptions", org_id.as_deref()))
            .await,
    );
    let credits = session
        .get(&with_org_id("/v1/billing/credits", org_id.as_deref()))
        .await?;
    // The month's spend needs the period start, and only a live subscription
    // has one; without it the usage call would aggregate an unknown range. A
    // failed usage read stays `None` — the monthly window is then withheld
    // rather than published with a fabricated zero spend.
    let usage = match &plan {
        PlanRead::Subscribed(subscription) => match subscription.period_start {
            Some(start) => {
                session
                    .get(&with_org_id(
                        &format!("/v1/usage/summary?since={start}"),
                        org_id.as_deref(),
                    ))
                    .await
            }
            None => None,
        },
        PlanRead::PayAsYouGo | PlanRead::Unknown => None,
    };
    let quota = build_quota(&credits, &plan, usage.as_deref(), email);
    if quota.is_none() {
        tracing::debug!(key_id, "Command Code quota probe: no usable reading");
    }
    quota
}

/// One account's authenticated GETs against the CLI backend.
struct Session<'ctx> {
    key_id: i64,
    origin: &'ctx str,
    api_key: &'ctx str,
    dns: Dns,
    transport: &'ctx Transport,
    proxy: Option<&'ctx ProxySpec>,
}

/// What the subscription endpoint answered, kept three-way on purpose: an
/// unreachable or unparseable endpoint is *not* a pay-as-you-go account, and
/// reporting it as one would publish a balance the vendor never stated.
enum PlanRead {
    /// The endpoint answered and there is no live subscription.
    PayAsYouGo,
    /// The endpoint answered with a live subscription and its period.
    Subscribed(Subscription),
    /// The endpoint failed or could not be decoded; nothing about the plan or
    /// the period is known.
    Unknown,
}

impl PlanRead {
    /// Decode the subscription answer. Only a decoded object under `data`
    /// counts as a subscription; a decoded answer without one (or without an
    /// active status) means pay-as-you-go.
    fn of(body: Option<String>) -> Self {
        let Some(body) = body else {
            return Self::Unknown;
        };
        let Ok(root) = serde_json::from_str::<Value>(&body) else {
            return Self::Unknown;
        };
        match root.get("data").filter(|data| data.is_object()) {
            Some(_) => match parse_subscription_value(&root) {
                Some(subscription) if subscription.is_active() => Self::Subscribed(subscription),
                _ => Self::PayAsYouGo,
            },
            None => Self::PayAsYouGo,
        }
    }
}

impl Session<'_> {
    /// Fetch one account path and return its body. Only the path and the status
    /// may reach a log line: the answer can echo the account's identity.
    async fn get(&self, path: &str) -> Option<String> {
        let deadline = Instant::now() + PROBE_TIMEOUT;
        let url = format!("{}{path}", self.origin);
        let headers = [("authorization", format!("Bearer {}", self.api_key))];
        let response = match self
            .transport
            .send_get_with_headers_with_proxy(&url, self.dns, &headers, &[], self.proxy, deadline)
            .await
        {
            Ok(response) => response,
            Err(error) => {
                tracing::warn!(key_id = self.key_id, path, %error, "Command Code quota probe: request failed");
                return None;
            }
        };
        let status = response.status().as_u16();
        let bytes = match self.transport.read_body(response, MAX_BODY, deadline).await {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::warn!(key_id = self.key_id, path, status, %error, "Command Code quota probe: unreadable response");
                return None;
            }
        };
        if !(200..300).contains(&status) {
            tracing::warn!(
                key_id = self.key_id,
                path,
                status,
                bytes = bytes.len(),
                "Command Code quota probe: rejected"
            );
            return None;
        }
        String::from_utf8(bytes).ok()
    }
}

fn org_id_of(whoami: &str) -> Option<String> {
    let root: Value = serde_json::from_str(whoami).ok()?;
    root.get("org")?
        .get("id")?
        .as_str()
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
}

/// The signed-in account's e-mail, for the card's identity line.
fn email_of(whoami: &str) -> Option<String> {
    let root: Value = serde_json::from_str(whoami).ok()?;
    text(root.get("user")?, "email")
}

fn with_org_id(path: &str, org_id: Option<&str>) -> String {
    match org_id {
        Some(org_id) => format!(
            "{path}{}orgId={org_id}",
            if path.contains('?') { '&' } else { '?' }
        ),
        None => path.to_owned(),
    }
}

/// The subscription the account is billed on, when one is live.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Subscription {
    pub plan_id: Option<String>,
    pub status: Option<String>,
    pub period_start: Option<Timestamp>,
    pub period_end: Option<Timestamp>,
}

impl Subscription {
    fn is_active(&self) -> bool {
        self.status
            .as_deref()
            .is_some_and(|status| ACTIVE_STATES.contains(&status))
    }
}

fn parse_subscription_value(root: &Value) -> Option<Subscription> {
    let data = root.get("data").filter(|data| data.is_object())?;
    Some(Subscription {
        plan_id: text(data, "planId"),
        status: text(data, "status"),
        period_start: timestamp(data.get("currentPeriodStart")),
        period_end: timestamp(data.get("currentPeriodEnd")),
    })
}

/// The credits answer: the month's remaining pools and the two rate windows.
#[derive(Clone, Debug, PartialEq)]
struct Credits {
    monthly: Option<f64>,
    purchased: Option<f64>,
    free: Option<f64>,
    five_hour: Option<RateWindow>,
    weekly: Option<RateWindow>,
    sandbox: Option<SandboxWindow>,
}

#[derive(Clone, Debug, PartialEq)]
struct RateWindow {
    used: f64,
    cap: f64,
    reset_at: Option<Timestamp>,
}

#[derive(Clone, Debug, PartialEq)]
struct SandboxWindow {
    used_minutes: f64,
    limit_minutes: f64,
    reset_at: Option<Timestamp>,
}

fn parse_credits(body: &str) -> Option<Credits> {
    let root: Value = serde_json::from_str(body).ok()?;
    let credits = root.get("credits")?;
    // `windowLimits` is a sibling of `credits`, not a child: reading it from
    // inside `credits` silently loses both rate windows.
    let windows = root.get("windowLimits");
    Some(Credits {
        // A pool the answer omits stays unknown, never a fabricated zero.
        monthly: amount(credits, "monthlyCredits"),
        purchased: amount(credits, "purchasedCredits"),
        free: amount(credits, "freeCredits"),
        five_hour: windows
            .and_then(|windows| windows.get("fiveHour"))
            .and_then(rate_window),
        weekly: windows
            .and_then(|windows| windows.get("weekly"))
            .and_then(rate_window),
        sandbox: root.get("sandboxMinutes").and_then(sandbox_window),
    })
}

fn rate_window(value: &Value) -> Option<RateWindow> {
    let used = amount(value, "used")?;
    let cap = amount(value, "cap")?;
    if cap <= 0. {
        return None;
    }
    Some(RateWindow {
        used,
        cap,
        reset_at: timestamp(value.get("resetAt")),
    })
}

fn sandbox_window(value: &Value) -> Option<SandboxWindow> {
    let used_minutes = amount(value, "usedMinutes")?;
    let limit_minutes = amount(value, "limitMinutes")?;
    if limit_minutes <= 0. && used_minutes <= 0. {
        return None;
    }
    Some(SandboxWindow {
        used_minutes,
        limit_minutes,
        reset_at: timestamp(value.get("resetAt")),
    })
}

fn usage_total_cost(body: &str) -> Option<f64> {
    let root: Value = serde_json::from_str(body).ok()?;
    amount(&root, "totalCost")
}

/// Assemble the card's reading. `plan` supplies the period, `usage_body` the
/// month's spend. Pure, so the mapping can be tested against the captured
/// answers without any network.
///
/// The monthly window exists only when the vendor stated its spend AND its
/// period end: without the spend a "0% used" window would be a fabrication, and
/// without the period end the window would carry no reset. A plan whose reading
/// failed is not pay-as-you-go, so it claims no balance either.
fn build_quota(
    credits_body: &str,
    plan: &PlanRead,
    usage_body: Option<&str>,
    email: Option<String>,
) -> Option<KeyQuota> {
    let credits = parse_credits(credits_body)?;
    let mut windows = Vec::new();
    if let Some(window) = credits.five_hour.as_ref() {
        push_rate_window(&mut windows, "5h", FIVE_HOUR_MINUTES, window);
    }
    if let Some(window) = credits.weekly.as_ref() {
        push_rate_window(&mut windows, "本周", WEEK_MINUTES, window);
    }
    // Sum only the pools the answer actually reported. `None` when it reported
    // none of them: "no figure" and "the vendor said 0" are different readings,
    // and collapsing them would publish a fabricated $0 balance.
    let remaining = match (credits.monthly, credits.purchased, credits.free) {
        (None, None, None) => None,
        (monthly, purchased, free) => {
            Some(monthly.unwrap_or(0.) + purchased.unwrap_or(0.) + free.unwrap_or(0.))
        }
    };
    let subscription = match plan {
        PlanRead::Subscribed(subscription) => Some(subscription),
        PlanRead::PayAsYouGo | PlanRead::Unknown => None,
    };
    let mut balance = None;
    let mut details = Vec::new();
    match plan {
        PlanRead::Subscribed(subscription) => {
            let spent = usage_body.and_then(usage_total_cost);
            let period_end = subscription.period_end;
            // Both boundaries must be stated: a nominal month is not a period,
            // and it would shift the reset the card and Smart rely on.
            let period = match (subscription.period_start, period_end) {
                (Some(start), Some(end)) if end > start => {
                    Some((end.as_second() - start.as_second()) / 60)
                }
                _ => None,
            };
            if let (Some(spent), Some(remaining), Some(end), Some(minutes)) =
                (spent, remaining, period_end, period)
            {
                let pool = spent + remaining;
                if pool > 0. {
                    let unit = PoolUnit::of(subscription.plan_id.as_deref());
                    windows.push(QuotaWindow {
                        name: "本月".to_string(),
                        used_pct: (100. * spent / pool).clamp(0., 100.),
                        resets_at: Some(end),
                        period_minutes: Some(minutes),
                        total: Some(unit.format(pool)),
                        used: Some(unit.format(spent)),
                    });
                }
            }
        }
        // Only a confirmed pay-as-you-go answer publishes the dollars left.
        PlanRead::PayAsYouGo => {
            if let Some(remaining) = remaining {
                balance = Some(super::Balance {
                    amount: remaining.max(0.),
                    symbol: "$".to_string(),
                });
            }
        }
        PlanRead::Unknown => {}
    }
    // Sandbox minutes are cloud-sandbox time, not model tokens. Smart takes the
    // minimum across a key's windows, so a sandbox window would demote an
    // account's model traffic for an unrelated pool — it stays a detail line.
    if let Some(sandbox) = credits.sandbox.as_ref()
        && sandbox.limit_minutes > 0.
    {
        let mut line = format!(
            "云分钟 {:.0}/{:.0}",
            sandbox.used_minutes, sandbox.limit_minutes
        );
        if let Some(reset_at) = sandbox.reset_at {
            line = format!("{line}（重置 {reset_at}）");
        }
        details.push(line);
    }
    if windows.is_empty() && balance.is_none() && details.is_empty() {
        return None;
    }
    // The card's canonical order is shortest window first; the generic endpoint
    // path sorts at its own choke point, so the dedicated path does it here.
    super::endpoint::sort_windows(&mut windows);
    Some(KeyQuota {
        windows,
        balance,
        plan: subscription.and_then(|subscription| subscription.plan_id.clone()),
        details,
        active_until: None,
        codex_resets: None,
        account_email: email,
    })
}

fn push_rate_window(
    windows: &mut Vec<QuotaWindow>,
    name: &str,
    period_minutes: i64,
    window: &RateWindow,
) {
    windows.push(QuotaWindow {
        name: name.to_string(),
        used_pct: (100. * window.used.max(0.) / window.cap).clamp(0., 100.),
        resets_at: window.reset_at,
        period_minutes: Some(period_minutes),
        total: None,
        used: None,
    });
}

fn text(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)?
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

/// Amounts arrive as numbers or numeric strings across vintages. A non-finite
/// figure (NaN, infinity) is not a reading.
fn amount(value: &Value, key: &str) -> Option<f64> {
    let value = value.get(key)?;
    let number = match value {
        Value::Number(number) => number.as_f64()?,
        Value::String(text) => text.trim().parse().ok()?,
        _ => return None,
    };
    number.is_finite().then_some(number)
}

/// A reset instant, as ISO-8601 or epoch seconds/milliseconds.
fn timestamp(value: Option<&Value>) -> Option<Timestamp> {
    let value = value?;
    if let Some(text) = value.as_str() {
        return text.parse().ok();
    }
    let number = value.as_i64()? as f64;
    if number <= 0. {
        return None;
    }
    // The credits windows report milliseconds (~1.8e12); anything smaller is
    // seconds (~1.8e9).
    let millis = if number < 1e12 {
        number * 1000.
    } else {
        number
    };
    Timestamp::from_millisecond(millis as i64).ok()
}
