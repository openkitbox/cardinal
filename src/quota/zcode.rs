//! ZCode account quota probes.
//!
//! Paid Coding Plans read the BigModel monitor endpoint with the account's
//! short-lived PAT; the five-hour / weekly windows come from the existing GLM
//! parser. Team rows add the subscription type parameter and, for BigModel,
//! the organization/project headers the shared PAT carries. Start Plan instead
//! reads `billing/balance` with the ZCode JWT and maps its plan entitlements to
//! windows.
//!
//! Every failure is decorative: no credential, host, payload text or vendor
//! error reaches a log or an HTTP response, and a reading with no usable window
//! returns `None` so the previous snapshot stays in place.

use std::time::Instant;

use jiff::Timestamp;
use serde_json::Value;
use sqlx::PgPool;

use super::KeyQuota;
use super::QuotaWindow;
use super::endpoint::MAX_BODY;
use super::endpoint::PROBE_TIMEOUT;
use super::endpoint::sort_windows;
use super::glm::parse_glm_quota;

use crate::capabilities::zcode::BASE_START;
use crate::capabilities::zcode::Endpoint as ZcodeEndpoint;
use crate::capabilities::zcode::endpoint as zcode_endpoint;
use crate::credentials::KeyCredential;
use crate::store::ProviderKeyRow;
use crate::upstream::Dns;
use crate::upstream::ProxySpec;
use crate::upstream::ZcodeTokens;
use crate::upstream::transport::Transport;
use crate::zcode::Family;
use crate::zcode::Plan;

/// The client version Start Plan's balance endpoint expects.
const APP_VERSION: &str = "4.1.2";
/// The balance endpoint requires a device id even for server-side probes.
/// One stable UUID per process keeps repeated readings in the same identity.
static DEVICE_MID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
/// Monitor subscription type for a team Coding Plan, per upstream family.
const TEAM_TYPE_ZAI: i32 = 2;
const TEAM_TYPE_BIGMODEL: i32 = 3;

const EXPIRY_KEYS: &[&str] = &[
    "expiresAt",
    "expireAt",
    "expireTime",
    "expiryTime",
    "expires_at",
    "period_end",
    "endTime",
    "resetAt",
    "resetTime",
    "validUntil",
];
const START_KEYS: &[&str] = &["startTime", "beginTime", "cycleStartTime", "period_start"];

/// Read one ZCode key's quota through the same single-flight token manager
/// dispatch uses. A probe refresh is therefore a chat refresh, never a second
/// cache of a PAT or of the ZCode JWT.
pub async fn fetch_zcode_quota(
    pool: &PgPool,
    base_url: &str,
    key: &ProviderKeyRow,
    dns: Dns,
    transport: &Transport,
    proxy: Option<&ProxySpec>,
) -> Option<KeyQuota> {
    let Some(endpoint) = zcode_endpoint(base_url) else {
        tracing::warn!(
            key_id = key.id,
            "ZCode quota probe: base_url is not whitelisted"
        );
        return None;
    };
    let Some(bundle) = key.zcode_oauth() else {
        tracing::warn!(key_id = key.id, "ZCode quota probe: no account credential");
        return None;
    };
    // The manager is installed at composition time and shared with relay, so
    // no second instance (or second cache) is created for a decorative probe.
    let Some(tokens) = ZcodeTokens::global() else {
        tracing::warn!(
            key_id = key.id,
            "ZCode quota probe: token manager not wired"
        );
        return None;
    };
    let plan = bundle.plan;
    let credential = KeyCredential::ZcodeOauth(bundle);
    let bearer = match tokens.resolve(pool, key.id, &credential, dns, proxy).await {
        Ok(bearer) => bearer,
        Err(error) => {
            tracing::warn!(key_id = key.id, error = %error, "ZCode quota probe: bearer unavailable");
            return None;
        }
    };
    let reading = Reading {
        transport,
        dns,
        key_id: key.id,
        proxy,
    };
    let mut quota = match endpoint {
        ZcodeEndpoint::Start => {
            let billing = BASE_START.strip_suffix("/anthropic")?;
            let url = format!("{billing}/billing/balance?app_version={APP_VERSION}");
            let device_mid = DEVICE_MID
                .get_or_init(|| uuid::Uuid::new_v4().to_string())
                .clone();
            let headers = [
                ("authorization", format!("Bearer {}", bearer.token())),
                ("X-Device-Mid", device_mid),
            ];
            let body = reading.get(&url, &headers, "start balance").await?;
            parse_start_balance(&body)
        }
        ZcodeEndpoint::Coding(family) => {
            let origin = base_url
                .trim_end_matches('/')
                .strip_suffix("/api/anthropic")?;
            let team_type = match (family, plan) {
                (Family::Zai, Plan::Team) => Some(TEAM_TYPE_ZAI),
                (Family::Bigmodel, Plan::Team) => Some(TEAM_TYPE_BIGMODEL),
                _ => None,
            };
            let path = "/api/monitor/usage/quota/limit";
            let url = match team_type {
                Some(team_type) => format!("{origin}{path}?type={team_type}"),
                None => format!("{origin}{path}"),
            };
            // The monitor endpoint takes the bare PAT (the GLM monitor
            // convention), while Start Plan above uses a Bearer JWT.
            let mut headers = vec![("authorization", bearer.token().to_owned())];
            if family == Family::Bigmodel
                && let Some((organization, project)) = bearer.bigmodel_team_scope()
            {
                headers.push(("bigmodel-organization", organization.to_owned()));
                headers.push(("bigmodel-project", project.to_owned()));
            }
            let body = reading.get(&url, &headers, "coding plan quota").await?;
            parse_glm_quota(&body)
        }
    }?;
    sort_windows(&mut quota.windows);
    Some(quota)
}

/// One probe's transport inputs; bundled to keep the send helper's arguments
/// below the lint ceiling without an allow.
struct Reading<'a> {
    transport: &'a Transport,
    dns: Dns,
    key_id: i64,
    proxy: Option<&'a ProxySpec>,
}

impl Reading<'_> {
    /// One bounded GET. Only the operation label, status and byte count are
    /// logged: the request headers carry the account's live token.
    async fn get(
        &self,
        url: &str,
        headers: &[(&'static str, String)],
        operation: &'static str,
    ) -> Option<String> {
        let deadline = Instant::now() + PROBE_TIMEOUT;
        let response = match self
            .transport
            .send_get_with_headers_with_proxy(url, self.dns, headers, &[], self.proxy, deadline)
            .await
        {
            Ok(response) => response,
            Err(_) => {
                tracing::warn!(
                    key_id = self.key_id,
                    operation,
                    "ZCode quota probe: request failed"
                );
                return None;
            }
        };
        let status = response.status();
        let bytes = match self.transport.read_body(response, MAX_BODY, deadline).await {
            Ok(bytes) => bytes,
            Err(_) => {
                tracing::warn!(
                    key_id = self.key_id,
                    operation,
                    "ZCode quota probe: response unreadable"
                );
                return None;
            }
        };
        if !status.is_success() {
            tracing::warn!(
                key_id = self.key_id,
                operation,
                status = status.as_u16(),
                bytes = bytes.len(),
                "ZCode quota probe: vendor rejected the call"
            );
            return None;
        }
        let text = std::str::from_utf8(&bytes).ok()?.trim();
        (!text.is_empty()).then(|| text.to_owned())
    }
}

/// Map Start Plan's balance envelope to windows. `data.plans` names the
/// entitlements and `data.balances[].capabilities` carries their allowances and
/// expiry; a payload with no usable capability is a transient empty reading,
/// not a snapshot-worthy zero.
fn parse_start_balance(body: &str) -> Option<KeyQuota> {
    let response: Value = serde_json::from_str(body).ok()?;
    let data = response.get("data")?;
    let plans = array(data.get("plans"))?;
    let balances = array(data.get("balances"))?;
    let mut windows = Vec::new();
    for balance in balances {
        let plan_id = entry_text(balance, &["planId", "plan_id", "id", "code"]);
        let plan = plan_id.and_then(|id| {
            plans
                .iter()
                .find(|plan| entry_text(plan, &["id", "planId", "plan_id", "code"]) == Some(id))
        });
        let plan_name = plan
            .and_then(|plan| entry_text(plan, &["name", "planName", "title"]))
            .or_else(|| {
                entry_text(
                    balance,
                    &["planName", "show_name", "showName", "name", "title"],
                )
            });
        for capability in array(balance.get("capabilities")).unwrap_or(&[]) {
            if let Some(window) = start_window(capability, balance, plan, plan_name) {
                windows.push(window);
            }
        }
    }
    if windows.is_empty() {
        return None;
    }
    Some(KeyQuota {
        windows,
        balance: None,
        plan: Some("Start Plan".to_owned()),
        details: Vec::new(),
        active_until: None,
        codex_resets: None,
        account_email: None,
    })
}

/// One plan capability becomes one window. The entitlement label and expiry
/// are the vendor's own; a missing allowance or label is not a reading.
fn start_window(
    capability: &Value,
    balance: &Value,
    plan: Option<&Value>,
    plan_name: Option<&str>,
) -> Option<QuotaWindow> {
    let entitlement = capability_label(capability)
        .or_else(|| {
            entry_text(
                capability,
                &[
                    "entitlement",
                    "entitlementName",
                    "capability",
                    "name",
                    "title",
                    "id",
                ],
            )
        })
        .or_else(|| entry_text(balance, &["show_name", "showName", "name", "title"]));
    let name = match (plan_name, entitlement) {
        (Some(plan), Some(entitlement)) if plan != entitlement => {
            format!("{plan} · {entitlement}")
        }
        (Some(plan), _) => plan.to_owned(),
        (None, Some(entitlement)) => entitlement.to_owned(),
        (None, None) => return None,
    };
    let total = entry_amount(
        capability,
        &[
            "total",
            "total_units",
            "remaining_units",
            "available_units",
            "limit",
            "quota",
            "capacity",
            "amount",
        ],
    )
    .or_else(|| {
        entry_amount(
            balance,
            &[
                "total",
                "total_units",
                "remaining_units",
                "available_units",
                "limit",
            ],
        )
    })?;
    if !total.is_finite() || total <= 0. {
        return None;
    }
    let used = entry_amount(
        capability,
        &["used", "used_units", "usage", "consumed", "spent"],
    )
    .or_else(|| {
        entry_amount(
            balance,
            &["used", "used_units", "usage", "consumed", "spent"],
        )
    })
    .unwrap_or(0.);
    let resets_at = entry_timestamp(capability, EXPIRY_KEYS)
        .or_else(|| entry_timestamp(balance, EXPIRY_KEYS))
        .or_else(|| plan.and_then(|plan| entry_timestamp(plan, EXPIRY_KEYS)));
    let period_minutes = entry_timestamp(capability, START_KEYS)
        .or_else(|| entry_timestamp(balance, START_KEYS))
        .or_else(|| plan.and_then(|plan| entry_timestamp(plan, START_KEYS)))
        .zip(resets_at)
        .map(|(start, end)| (end - start).as_secs() / 60)
        .filter(|minutes| *minutes > 0);
    Some(QuotaWindow {
        name,
        used_pct: (used * 100. / total).clamp(0., 100.),
        resets_at,
        period_minutes,
        total: display_entry(
            capability,
            &[
                "total",
                "total_units",
                "remaining_units",
                "available_units",
                "limit",
                "quota",
                "capacity",
                "amount",
            ],
        )
        .or_else(|| Some(total.to_string())),
        used: display_entry(
            capability,
            &["used", "used_units", "usage", "consumed", "spent"],
        )
        .or_else(|| Some(used.to_string())),
    })
}

fn array(value: Option<&Value>) -> Option<&[Value]> {
    value?.as_array().map(Vec::as_slice)
}

/// Start Plan's `capabilities` entries are strings such as `model:glm-5.4`.
fn capability_label(value: &Value) -> Option<&str> {
    let text = value.as_str()?.trim();
    let label = text.strip_prefix("model:").unwrap_or(text).trim();
    (!label.is_empty()).then_some(label)
}

fn entry<'a>(value: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    keys.iter()
        .find_map(|key| value.get(*key))
        .filter(|value| !value.is_null())
}

fn entry_text<'a>(value: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .filter_map(|key| value.get(*key))
        .filter_map(Value::as_str)
        .map(str::trim)
        .find(|text| !text.is_empty())
}

fn entry_amount(value: &Value, keys: &[&str]) -> Option<f64> {
    keys.iter()
        .filter_map(|key| value.get(*key))
        .find_map(|value| match value {
            Value::Number(number) => number.as_f64(),
            Value::String(text) => text.trim().parse::<f64>().ok(),
            _ => None,
        })
        .filter(|number| number.is_finite())
}

fn display(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(text) if !text.trim().is_empty() => Some(text.trim().to_owned()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn display_entry(value: &Value, keys: &[&str]) -> Option<String> {
    keys.iter()
        .filter_map(|key| value.get(*key))
        .find_map(|value| display(Some(value)))
}

fn entry_timestamp(value: &Value, keys: &[&str]) -> Option<Timestamp> {
    timestamp(entry(value, keys))
}

/// Vendor fields carry either epoch milliseconds/seconds or a timestamp string.
fn timestamp(value: Option<&Value>) -> Option<Timestamp> {
    match value? {
        Value::Number(number) => number.as_i64().and_then(millis_timestamp),
        Value::String(text) => {
            let text = text.trim();
            if let Ok(value) = text.parse::<i64>()
                && let Some(at) = millis_timestamp(value)
            {
                return Some(at);
            }
            text.parse::<Timestamp>().ok()
        }
        _ => None,
    }
}

fn millis_timestamp(value: i64) -> Option<Timestamp> {
    let millis = if value.abs() > 100_000_000_000 {
        value
    } else {
        value.checked_mul(1000)?
    };
    Timestamp::from_millisecond(millis).ok()
}
