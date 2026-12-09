use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::SignedDuration;
use jiff::Timestamp;

use crate::capabilities::workbuddy::host_build_from_value;

/// Persisted WorkBuddy OAuth credentials and account identity.
#[derive(Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub struct WorkbuddyOAuth {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_at: Timestamp,
    pub refresh_expires_at: Option<Timestamp>,
    pub uid: String,
    /// Human-readable account name for display only (nickname / phone / uid,
    /// with the enterprise suffix). Never used for request headers or identity;
    /// optional so bundles stored before this field round-trip through CAS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_name: Option<String>,
    pub domain: Option<String>,
    pub token_type: Option<String>,
    pub enterprise_id: Option<String>,
}

impl std::fmt::Debug for WorkbuddyOAuth {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WorkbuddyOAuth")
            .field("expires_at", &self.expires_at)
            .field("refresh_expires_at", &self.refresh_expires_at)
            .field("uid", &self.uid)
            .field("account_name", &self.account_name)
            .field("domain", &self.domain)
            .field("token_type", &self.token_type)
            .field("enterprise_id", &self.enterprise_id)
            .finish_non_exhaustive()
    }
}

impl WorkbuddyOAuth {
    /// Validate the shape and bounded lifetime of a persisted bundle.
    ///
    /// An already-expired bundle is accepted deliberately: the token manager
    /// refreshes it before use. The upper bound prevents accidentally storing a
    /// vendor timestamp with the wrong unit or an unbounded credential.
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.access_token.trim().is_empty() {
            anyhow::bail!("WorkBuddy access token is empty");
        }
        if self.refresh_token.trim().is_empty() {
            anyhow::bail!("WorkBuddy refresh token is empty");
        }
        let bound = Timestamp::now()
            .checked_add(SignedDuration::from_hours(24 * 730))
            .map_err(|_| anyhow::anyhow!("WorkBuddy expiry bound overflowed"))?;
        if self.expires_at > bound {
            anyhow::bail!("WorkBuddy access expiry is too far in the future");
        }
        if self
            .refresh_expires_at
            .is_some_and(|expires_at| expires_at > bound)
        {
            anyhow::bail!("WorkBuddy refresh expiry is too far in the future");
        }
        if self
            .domain
            .as_deref()
            .is_some_and(|domain| host_build_from_value(domain).is_none())
        {
            anyhow::bail!("WorkBuddy domain is not an allowed HTTPS host");
        }
        Ok(())
    }

    /// The access token's own `(issued_at, expires_at)` claims, when it is a
    /// JWT naming both.
    ///
    /// This is timing evidence only; the signature is never checked here.
    #[must_use]
    pub(crate) fn access_token_claims(&self) -> Option<(Timestamp, Timestamp)> {
        let (issued_at, expires_at) = jwt_times(&self.access_token)?;
        let issued_at = Timestamp::from_second(issued_at).ok()?;
        let expires_at = Timestamp::from_second(expires_at).ok()?;
        (expires_at > issued_at).then_some((issued_at, expires_at))
    }
}

/// A JWT's `exp` claim, for a rotated refresh token whose response omitted its
/// new expiry. The signature is not verified: this value only bounds the
/// refresh attempt's own lifetime.
pub(crate) fn jwt_expires_at(token: &str) -> Option<Timestamp> {
    Timestamp::from_second(jwt_number(&jwt_payload(token)?, "exp")?).ok()
}

fn jwt_times(token: &str) -> Option<(i64, i64)> {
    let value = jwt_payload(token)?;
    Some((jwt_number(&value, "iat")?, jwt_number(&value, "exp")?))
}

fn jwt_payload(token: &str) -> Option<serde_json::Value> {
    let payload = token
        .split('.')
        .nth(1)
        .filter(|payload| !payload.is_empty())?;
    let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn jwt_number(value: &serde_json::Value, name: &str) -> Option<i64> {
    value
        .get(name)
        .and_then(serde_json::Value::as_i64)
        .filter(|value| *value > 0)
}
