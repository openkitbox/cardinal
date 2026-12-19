use dashmap::DashMap;
use sqlx::PgPool;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

use jiff::Timestamp;

use crate::opencode::OpencodeOAuth;
use crate::opencode::is_opencode_console_url;
use crate::upstream::Dns;
use crate::upstream::ProxySpec;
use crate::upstream::transport::Transport;

use super::KeyQuota;
use super::QuotaWindow;
use super::endpoint::MAX_BODY;
use super::endpoint::PROBE_TIMEOUT;
use super::endpoint::sort_windows;

/// Leave room in the GUI's 30-second request budget for the OpenCode Go
/// status read (and its usage fallback), up to 8 seconds each, plus response
/// handling. Only the optional OpenCode probe is capped.
const OPENCODE_PROBE_BUDGET: Duration = Duration::from_secs(18);
/// How long a relay-triggered OpenCode status refresh of one key is reused for
/// simultaneous 429s: at most one probe per key per window, never a probe
/// storm from a same-wave burst of refusals.
const RELAY_STATUS_REFRESH_COALESCE: Duration = Duration::from_secs(2);

/// Attach a subscription validity end carried by a status read to a fallback
/// usage quota. A missing fallback reading stays `None` (no fabricated quota).
fn attach_active_until(
    reading: Option<KeyQuota>,
    active_until: Option<jiff::Timestamp>,
) -> Option<KeyQuota> {
    reading.map(|mut quota| {
        quota.active_until = active_until;
        quota
    })
}

/// One relay-triggered OpenCode status read: the persisted/cached reading plus
/// the exact status verdict used by the cooldown decision.
#[derive(Clone)]
pub(crate) struct OpencodeGoRefresh {
    pub quota: Option<KeyQuota>,
    pub status: OpencodeStatusKind,
    /// The subscription's validity end from the exact status read, when it
    /// carried one. Kept separately from `quota` so a status without meter
    /// windows still lets the failure path see an ended subscription.
    pub active_until: Option<jiff::Timestamp>,
}

/// The inputs of one OpenCode account probe. Grouped so the full admin
/// fan-out and the relay's 429 refresh share one body, one token manager and
/// one probe budget without drifting apart.
pub(crate) struct OpencodeProbeInput<'a> {
    pub pool: &'a PgPool,
    pub transport: &'a crate::upstream::transport::Transport,
    pub tokens: &'a crate::upstream::OpencodeTokens,
    pub key_id: i64,
    pub provider_name: &'a str,
    pub base_url: &'a str,
    pub dns: crate::upstream::Dns,
    pub proxy: Option<&'a crate::upstream::ProxySpec>,
}

/// Probe one OpenCode account with the shared token manager and admin probe
/// budget: exact Go console status when the provider is OpenCode Go, falling
/// back to the usage endpoint when status is unavailable or has no usable
/// meter window. Never reads a static api_key.
pub(crate) async fn probe_opencode(input: &OpencodeProbeInput<'_>) -> OpencodeGoRefresh {
    let deadline = Instant::now() + OPENCODE_PROBE_BUDGET;
    match input
        .tokens
        .resolve(input.pool, input.key_id, input.proxy)
        .await
    {
        Ok(bundle) => {
            // OpenCode Go's console status is the exact primary reading
            // (meters plus subscription validity). A status request/parse
            // failure or a status with no usable meter windows both fall back
            // once to the usage endpoint, carrying a valid active_until from
            // the status when it reported one without windows. The 18-second
            // relay probe budget leaves room for that intentional fallback.
            let status = if super::is_opencode_go(input.provider_name, input.base_url) {
                fetch_opencode_go_status(&bundle, input.dns, input.transport, input.proxy, deadline)
                    .await
            } else {
                None
            };
            let status_kind = match &status {
                None => OpencodeStatusKind::Unavailable,
                Some(status) if status.quota.is_some() => OpencodeStatusKind::Meters,
                Some(_) => OpencodeStatusKind::NoWindows,
            };
            let active_until = status.as_ref().and_then(|status| status.active_until);
            let quota = match status.and_then(|status| status.quota) {
                Some(reading) => Some(reading),
                None => {
                    let reading = super::fetch_quota(
                        input.provider_name,
                        input.base_url,
                        &bundle.access_token,
                        bundle.org_id.as_deref(),
                        input.dns,
                        input.transport,
                        input.proxy,
                    )
                    .await;
                    attach_active_until(reading, active_until)
                }
            };
            OpencodeGoRefresh {
                quota,
                status: status_kind,
                active_until,
            }
        }
        Err(error) => {
            // Quota is decorative: a credential-plane failure only costs this
            // round's reading.
            tracing::warn!(key_id = input.key_id, error = %error, "quota probe: OpenCode bearer unavailable");
            OpencodeGoRefresh {
                quota: None,
                status: OpencodeStatusKind::Unavailable,
                active_until: None,
            }
        }
    }
}

pub(crate) type RefreshSlot = Arc<Mutex<Option<(Instant, OpencodeGoRefresh)>>>;

/// One gate per key: simultaneous relay 429s for the same account coalesce
/// behind it (one probe, then a short reuse window). Unrelated keys use
/// unrelated slots; the lock is never held across another key's work.
fn relay_status_gate(gates: &DashMap<i64, RefreshSlot>, key_id: i64) -> RefreshSlot {
    gates
        .entry(key_id)
        .or_insert_with(|| Arc::new(Mutex::new(None)))
        .clone()
}

/// Refresh one OpenCode account's exact console status on a relay 429, along
/// the same probe/persist/SmartCache path as the admin single-key refresh.
/// Simultaneous 429s for one key share a single probe; the failure path may
/// await this key's slot, never an unrelated key's.
pub(crate) async fn refresh_opencode_go_status(
    input: OpencodeProbeInput<'_>,
    smart_cache: &crate::relay::SmartCache,
    activity: &crate::activity::ActivitySink,
    gates: &DashMap<i64, RefreshSlot>,
) -> OpencodeGoRefresh {
    let slot = relay_status_gate(gates, input.key_id);
    let mut slot_guard = slot.lock().await;
    if let Some((at, cached)) = slot_guard.as_ref()
        && at.elapsed() < RELAY_STATUS_REFRESH_COALESCE
    {
        return cached.clone();
    }
    // The per-key slot stays held across this key's probe and its own
    // snapshot writes: waiters then observe the persisted/cached reading
    // before deciding, and no other key or request send is gated by it.
    let started_at = jiff::Timestamp::now();
    let probe = probe_opencode(&input).await;
    let probed_at = jiff::Timestamp::now();
    super::publish_quota_reading(
        input.pool,
        smart_cache,
        activity,
        input.key_id,
        started_at,
        probed_at,
        probe.quota.as_ref(),
    )
    .await;
    *slot_guard = Some((Instant::now(), probe.clone()));
    probe
}

/// What the exact OpenCode Go console status said when the relay refreshed a
/// key on a 429. `Meters` carries the exact status windows in `quota`;
/// `NoWindows` means the status succeeded without a usable meter window;
/// `Unavailable` means the status read failed (the probe may still have a
/// `/zen/go/v1/usage` fallback in `quota`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OpencodeStatusKind {
    Unavailable,
    NoWindows,
    Meters,
}

/// OpenCode Go plan usage fallback (`/zen/go/v1/usage`):
/// `{"usage":{"rolling":{"status":"ok","percent":37,"resetsAt":"<RFC3339>"},
///            "weekly":{…},"monthly":{"status":"rate-limited","percent":100,…}}}`.
/// Rolling is the 5-hour window, weekly 7 days and monthly the month, whose
/// length is only approximated here. A window's vendor `resetsAt` is kept
/// even at 0%: the console's exact status is the preferred source, this
/// endpoint only backs static keys and status-parse failures.
pub(super) fn parse_opencode_go_quota(body: &str) -> Option<KeyQuota> {
    #[derive(serde::Deserialize)]
    struct Response {
        #[serde(default)]
        usage: std::collections::HashMap<String, Window>,
    }
    #[derive(serde::Deserialize)]
    struct Window {
        percent: Option<f64>,
        #[serde(rename = "resetsAt")]
        resets_at: Option<String>,
    }
    let response: Response = serde_json::from_str(body).ok()?;
    let windows = [
        ("rolling", "5h", 300),
        ("weekly", "7d", 7 * 1440),
        ("monthly", "本月", 30 * 1440),
    ]
    .into_iter()
    .filter_map(|(key, name, period_minutes)| {
        let window = response.usage.get(key)?;
        let used_pct = window.percent?.clamp(0., 100.);
        let resets_at = parse_timestamp(window.resets_at.as_deref());
        Some(QuotaWindow {
            name: name.to_string(),
            used_pct,
            resets_at,
            period_minutes: Some(period_minutes as i64),
            total: None,
            used: None,
        })
    })
    .collect::<Vec<_>>();
    if windows.is_empty() {
        None
    } else {
        Some(KeyQuota {
            windows,
            balance: None,
            plan: None,
            details: Vec::new(),
            active_until: None,
            codex_resets: None,
            account_email: None,
        })
    }
}

/// A console status read: the exact meter quota when at least one usable
/// window exists, plus the subscription validity end from `access.endsAt`.
/// The two are separate so a usage fallback can still carry a valid
/// `active_until` when status yielded no usable meter window.
pub(crate) struct OpencodeGoStatus {
    pub quota: Option<KeyQuota>,
    pub active_until: Option<Timestamp>,
}

/// OpenCode Go console status (`/console/api/go/status`): `access.meters`
/// carries each window's exact `usedMicroCents`/`limitMicroCents` and its
/// real `startsAt`/`resetsAt`, and `access.endsAt` is the subscription's
/// validity end. A meter with no limit (a never-triggered 5h window) is
/// omitted rather than given a fabricated 0% anchor. The month window's
/// period starts at `access.startsAt`, falling back to `month.startsAt`.
pub(super) fn parse_opencode_go_status(body: &[u8]) -> Option<OpencodeGoStatus> {
    #[derive(serde::Deserialize)]
    struct Response {
        access: Option<Access>,
    }
    #[derive(serde::Deserialize)]
    struct Access {
        #[serde(rename = "startsAt")]
        starts_at: Option<String>,
        #[serde(rename = "endsAt")]
        ends_at: Option<String>,
        meters: Option<Meters>,
    }
    #[derive(serde::Deserialize)]
    struct Meters {
        #[serde(rename = "fiveHour")]
        five_hour: Option<Meter>,
        week: Option<Meter>,
        month: Option<Meter>,
    }
    let response: Response = serde_json::from_slice(body).ok()?;
    let access = response.access?;
    let ends_at = parse_timestamp(access.ends_at.as_deref());
    let access_start = parse_timestamp(access.starts_at.as_deref());
    let mut windows = Vec::new();
    if let Some(meters) = access.meters.as_ref() {
        if let Some(window) = meter_window("5h", meters.five_hour.as_ref(), true) {
            windows.push(window);
        }
        if let Some(window) = meter_window("7d", meters.week.as_ref(), false) {
            windows.push(window);
        }
        if let Some(meter) = meters.month.as_ref() {
            let resets_at = parse_timestamp(meter.resets_at.as_deref()).or(ends_at);
            let starts_at = access_start.or_else(|| parse_timestamp(meter.starts_at.as_deref()));
            if let Some(window) = meter_window_with_reset("本月", meter, starts_at, resets_at) {
                windows.push(window);
            }
        }
    }
    sort_windows(&mut windows);
    if windows.is_empty() {
        return ends_at.map(|active_until| OpencodeGoStatus {
            quota: None,
            active_until: Some(active_until),
        });
    }
    Some(OpencodeGoStatus {
        quota: Some(KeyQuota {
            windows,
            balance: None,
            plan: None,
            details: Vec::new(),
            active_until: ends_at,
            codex_resets: None,
            account_email: None,
        }),
        active_until: ends_at,
    })
}

/// One status meter, shared by the windows parsed from it.
#[derive(serde::Deserialize)]
struct Meter {
    #[serde(rename = "usedMicroCents")]
    used_micro_cents: Option<f64>,
    #[serde(rename = "limitMicroCents")]
    limit_micro_cents: Option<f64>,
    #[serde(rename = "startsAt")]
    starts_at: Option<String>,
    #[serde(rename = "resetsAt")]
    resets_at: Option<String>,
}

fn parse_timestamp(text: Option<&str>) -> Option<Timestamp> {
    text.and_then(|text| text.parse().ok())
}

fn used_pct(used_micro_cents: Option<f64>, limit_micro_cents: Option<f64>) -> Option<f64> {
    let used = used_micro_cents?;
    let limit = limit_micro_cents?;
    (limit > 0.0).then(|| (used / limit * 100.0).clamp(0.0, 100.0))
}

fn real_period_minutes(start: Option<Timestamp>, end: Option<Timestamp>) -> Option<i64> {
    let start = start?;
    let end = end?;
    (end > start).then(|| ((end - start).as_secs() / 60).max(1))
}

/// One status meter as a window. `require_start` drops a never-triggered
/// rolling window (the console leaves `startsAt` null until it engages).
fn meter_window(name: &str, meter: Option<&Meter>, require_start: bool) -> Option<QuotaWindow> {
    let meter = meter?;
    let starts_at = parse_timestamp(meter.starts_at.as_deref());
    if require_start && starts_at.is_none() {
        return None;
    }
    let resets_at = parse_timestamp(meter.resets_at.as_deref());
    meter_window_with_reset(name, meter, starts_at, resets_at)
}

fn meter_window_with_reset(
    name: &str,
    meter: &Meter,
    starts_at: Option<Timestamp>,
    resets_at: Option<Timestamp>,
) -> Option<QuotaWindow> {
    let used_pct = used_pct(meter.used_micro_cents, meter.limit_micro_cents)?;
    let period_minutes = real_period_minutes(starts_at, resets_at);
    Some(QuotaWindow {
        name: name.to_string(),
        used_pct,
        resets_at,
        period_minutes,
        total: None,
        used: None,
    })
}

/// Read the Go plan's exact console status: meter windows plus the
/// subscription's `access.endsAt`. A request or parse failure returns `None`
/// so the caller can fall back to `/zen/go/v1/usage`.
pub(crate) async fn fetch_opencode_go_status(
    bundle: &OpencodeOAuth,
    dns: Dns,
    transport: &Transport,
    proxy: Option<&ProxySpec>,
    refresh_deadline: Instant,
) -> Option<OpencodeGoStatus> {
    let deadline = subscription_deadline(Instant::now(), refresh_deadline)?;
    if !is_opencode_console_url(&bundle.server) {
        tracing::warn!("OpenCode Go status probe: invalid console URL");
        return None;
    }
    // The guard normalizes the stored URL; never append a path to its raw text.
    let url = "https://opencode.ai/console/api/go/status";
    let mut headers = vec![("authorization", format!("Bearer {}", bundle.access_token))];
    if let Some(org_id) = &bundle.org_id {
        headers.push(("x-opencode-org-id", org_id.clone()));
    }
    // The transport's opening timeout alone does not cover DNS/proxy setup.
    let body = tokio::time::timeout_at(deadline.into(), async {
        let response = transport
            .send_get_with_headers_with_proxy(url, dns, &headers, &[], proxy, deadline)
            .await
            .map_err(|_| "request failed")?;
        if !response.status().is_success() {
            return Err("unexpected HTTP status");
        }
        transport
            .read_body(response, MAX_BODY, deadline)
            .await
            .map_err(|_| "unreadable response")
    })
    .await;
    match body {
        Ok(Ok(body)) => {
            let reading = parse_opencode_go_status(&body);
            if reading.is_none() {
                tracing::debug!("OpenCode Go status probe: unparseable status");
            }
            reading
        }
        Ok(Err(reason)) => {
            tracing::debug!(reason, "OpenCode Go status probe failed");
            None
        }
        Err(_) => {
            tracing::debug!("OpenCode Go status probe timed out");
            None
        }
    }
}

fn subscription_deadline(now: Instant, refresh_deadline: Instant) -> Option<Instant> {
    (now < refresh_deadline).then(|| refresh_deadline.min(now + PROBE_TIMEOUT))
}
