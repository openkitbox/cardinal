use std::time::Instant;

use jiff::Timestamp;
use serde_json::Value;

use crate::opencode::OpencodeOAuth;
use crate::opencode::is_opencode_console_url;
use crate::upstream::Dns;
use crate::upstream::ProxySpec;
use crate::upstream::transport::Transport;

use super::KeyQuota;
use super::QuotaWindow;
use super::endpoint::MAX_BODY;
use super::endpoint::PROBE_TIMEOUT;

/// OpenCode Go plan usage (`/zen/go/v1/usage`):
/// `{"usage":{"rolling":{"status":"ok","percent":37,"resetsAt":"<RFC3339>"},
///            "weekly":{…},"monthly":{"status":"rate-limited","percent":100,…}}}`
/// — rolling is the 5-hour window, weekly 7 days, monthly the month. A window
/// at 0% reports resetsAt as now-plus-its-length, a time nothing happens at,
/// so its reset is left out.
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
        let resets_at = if used_pct > 0. {
            window
                .resets_at
                .as_deref()
                .and_then(|text| text.parse().ok())
        } else {
            None
        };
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

/// Read the validity of the current Go subscription, not its renewal date or
/// a usage reset. A missing result must not discard the account's usage.
pub(crate) async fn fetch_opencode_go_active_until(
    bundle: &OpencodeOAuth,
    dns: Dns,
    transport: &Transport,
    proxy: Option<&ProxySpec>,
    refresh_deadline: Instant,
) -> Option<Timestamp> {
    let deadline = subscription_deadline(Instant::now(), refresh_deadline)?;
    if !is_opencode_console_url(&bundle.server) {
        tracing::warn!("OpenCode Go subscription probe: invalid console URL");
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
        Ok(Ok(body)) => parse_opencode_subscription(&body),
        Ok(Err(reason)) => {
            tracing::debug!(reason, "OpenCode Go subscription probe failed");
            None
        }
        Err(_) => {
            tracing::debug!("OpenCode Go subscription probe timed out");
            None
        }
    }
}

fn subscription_deadline(now: Instant, refresh_deadline: Instant) -> Option<Instant> {
    (now < refresh_deadline).then(|| refresh_deadline.min(now + PROBE_TIMEOUT))
}

fn parse_opencode_subscription(body: &[u8]) -> Option<Timestamp> {
    let response: Value = serde_json::from_slice(body).ok()?;
    response
        .get("access")?
        .get("endsAt")?
        .as_str()?
        .parse()
        .ok()
}
