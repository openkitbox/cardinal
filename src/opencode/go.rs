//! Official Go endpoint identity and conservative classification of its HTTP 429s.
//! No I/O, mutable state, or local backoff policy lives here.

use jiff::SignedDuration;
use jiff::Timestamp;
use serde_json::Value;

use crate::quota::QuotaWindow;

/// Scope proved by the rejection itself. Unknown limits cover the entire service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Go429Scope {
    Account,
    Model,
    Service,
}

/// Absolute, future deadlines from the upstream and (only for explicit quota
/// refusals) exhausted subscription windows. The gate owns local fallback timing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Go429 {
    pub scope: Go429Scope,
    pub retry_at: Option<Timestamp>,
    pub reset_at: Option<Timestamp>,
}

impl Go429 {
    /// Never shorten an upstream deadline in favor of another piece of evidence.
    #[must_use]
    pub fn trusted_until(&self) -> Option<Timestamp> {
        self.retry_at.max(self.reset_at)
    }
}

/// Both documented Go base paths share the same official service. Provider names
/// and route labels are not evidence of service identity.
#[must_use]
pub fn is_opencode_go_url(base_url: &str) -> bool {
    reqwest::Url::parse(base_url.trim()).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host_str() == Some("opencode.ai")
            && url.port_or_known_default() == Some(443)
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && matches!(
                url.path().trim_end_matches('/'),
                "/zen/go" | "/inference/go"
            )
    })
}

/// Classify a real HTTP rejection from the official Go service. An absent or
/// ambiguous error marker never proves that one account or model is at fault.
#[must_use]
pub fn classify_go_429(
    base_url: &str,
    status: u16,
    body: &[u8],
    retry_after: Option<&str>,
    reset_header: Option<&str>,
    windows: &[QuotaWindow],
    now: Timestamp,
) -> Option<Go429> {
    if status != 429 || !is_opencode_go_url(base_url) {
        return None;
    }
    let json: Option<Value> = serde_json::from_slice(body).ok();
    // Only inspect the actual error envelope (or a plain-text error), never
    // arbitrary metadata, echoed request content, or nested unrelated strings.
    let error = json
        .as_ref()
        .map(|value| value.get("error").unwrap_or(value));
    let scope = error.map_or_else(
        || marker_scope(std::str::from_utf8(body).unwrap_or_default()),
        error_scope,
    );
    let retry_at = retry_after.and_then(|raw| retry_deadline(raw, now));
    let mut reset_at = reset_header.and_then(|raw| reset_deadline(raw, now));
    if scope == Go429Scope::Account {
        let exhausted = windows
            .iter()
            .filter(|window| window.used_pct.is_finite() && window.used_pct >= 100.)
            .filter_map(|window| window.resets_at)
            .filter(|at| *at > now)
            .max();
        reset_at = reset_at
            .max(exhausted)
            .max(error.and_then(|value| body_reset(value, now)));
    }
    Some(Go429 {
        scope,
        retry_at,
        reset_at,
    })
}

fn marker_scope(marker: &str) -> Go429Scope {
    match marker.trim().trim_end_matches('.') {
        "GoUsageLimitError" => Go429Scope::Account,
        "Endpoint is unavailable" => Go429Scope::Model,
        _ => Go429Scope::Service,
    }
}

fn error_scope(error: &Value) -> Go429Scope {
    let markers = ["type", "code", "name", "message"];
    let mut scope = marker_scope(error.as_str().unwrap_or_default());
    for field in markers {
        if let Some(marker @ (Go429Scope::Account | Go429Scope::Model)) =
            error.get(field).and_then(Value::as_str).map(marker_scope)
        {
            if scope != Go429Scope::Service && scope != marker {
                return Go429Scope::Service;
            }
            scope = marker;
        }
    }
    scope
}

fn seconds_deadline(seconds: f64, now: Timestamp) -> Option<Timestamp> {
    if !seconds.is_finite() || seconds <= 0. {
        return None;
    }
    let delay = SignedDuration::try_from_secs_f64(seconds).ok()?;
    now.checked_add(delay).ok().filter(|at| *at > now)
}

fn retry_deadline(raw: &str, now: Timestamp) -> Option<Timestamp> {
    let raw = raw.trim();
    if let Ok(seconds) = raw.parse::<f64>() {
        return seconds_deadline(seconds, now);
    }
    jiff::fmt::rfc2822::DateTimeParser::new()
        .parse_timestamp(raw)
        .ok()
        .filter(|at| *at > now)
}

fn reset_deadline(raw: &str, now: Timestamp) -> Option<Timestamp> {
    let raw = raw.trim();
    if let Ok(at) = raw.parse::<Timestamp>() {
        return (at > now).then_some(at);
    }
    if let Ok(epoch) = raw.parse::<i64>() {
        let at = if epoch > 1_000_000_000_000 {
            Timestamp::from_millisecond(epoch).ok()?
        } else {
            Timestamp::from_second(epoch).ok()?
        };
        return (at > now).then_some(at);
    }
    // Strip suffixes without slicing at arbitrary byte offsets.
    for (unit, scale) in [('s', 1.), ('m', 60.), ('h', 3600.)] {
        if let Some(digits) = raw.strip_suffix(unit) {
            return seconds_deadline(digits.parse::<f64>().ok()? * scale, now);
        }
    }
    None
}

fn body_reset(error: &Value, now: Timestamp) -> Option<Timestamp> {
    let absolute = error.get("resets_at").and_then(|value| {
        if let Some(epoch) = value.as_i64() {
            Timestamp::from_second(epoch).ok().filter(|at| *at > now)
        } else {
            value.as_str().and_then(|raw| reset_deadline(raw, now))
        }
    });
    let relative = error
        .get("resets_in_seconds")
        .and_then(Value::as_f64)
        .and_then(|seconds| seconds_deadline(seconds, now));
    absolute.max(relative)
}
