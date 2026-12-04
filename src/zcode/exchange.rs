//! Vendor HTTP for ZCode's short-lived model credential.
//!
//! This module is the only place that talks to the Z.ai / BigModel business
//! plane. It takes a login bundle that the caller already holds and returns
//! three facts: a business JWT (Z.ai only), the dedicated API key's location,
//! and a short-lived project access token (PAT). It never reads or writes the
//! database, never stores a PAT, and never copies a credential into a log or an
//! error: every failure is one of the fixed [`ExchangeError`] verdicts.
//!
//! Hosts are fixed by family. The login provider only decides which token is
//! sent: `zai_cn` has no business-JWT step, and a paid `zai_cn` login carries
//! the linked BigModel token in the bundle's access token.

use std::sync::Arc;
use std::time::{Duration, Instant};

use jiff::{SignedDuration, Timestamp};
use serde_json::Value;

use crate::protocol::Prepared;
use crate::protocol::ProtocolId;
use crate::upstream::Dns;
use crate::upstream::ProxySpec;
use crate::upstream::transport::{MAX_ERROR_BODY, Transport, TransportError};
use crate::zcode::{Family, Plan, USAGE_SCENE, ZcodeOAuth, api_key_name};

/// Whole-call budget for one credential-plane request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// Hard cap on a business-plane answer: these endpoints answer small JSON
/// documents, and an unbounded body must never be buffered behind a key's gate.
const MAX_BODY: usize = MAX_ERROR_BODY;

/// The version the desktop client reports when minting a PAT.
const CLIENT_VERSION: &str = "4.1.2";

/// The token endpoint has no chat protocol; `Prepared.protocol` is only read by
/// the transport's stream framer, which this unary path never calls.
const TOKEN_PROTOCOL: ProtocolId = ProtocolId::OpenAiChat;

/// Fixed business origins for production traffic. Every request goes to one of
/// these hosts; callers cannot substitute an origin.
#[derive(Clone)]
pub struct Origins {
    pub(crate) zai: String,
    pub(crate) bigmodel: String,
}

impl Default for Origins {
    fn default() -> Self {
        Self {
            zai: "https://api.z.ai".to_owned(),
            bigmodel: "https://open.bigmodel.cn".to_owned(),
        }
    }
}

/// What one exchange call handed back. Debug redacts the token.
pub struct Issued {
    pub token: Arc<str>,
    pub expires_at: Timestamp,
}

impl std::fmt::Debug for Issued {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Issued")
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// The non-secret coordinates of the dedicated API key. Only `api_key_id` is
/// ever persisted; the organization and project come from the bundle or from
/// the customer-info answer at exchange time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyLocation {
    pub organization_id: String,
    pub project_id: String,
    pub api_key_id: String,
}

/// A credential-plane verdict; no upstream words, URL or token is carried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExchangeError {
    /// The login is gone, a required scope/key is absent, or the row is not a
    /// ZCode bundle. Only a new login or a new key selection recovers it.
    Missing,
    /// The login token or issued credential is no longer accepted.
    Expired,
    /// Network, timeout, 429 or 5xx: a retry later can succeed.
    Unavailable,
    /// A 2xx answer that does not satisfy the schema, or any other status.
    InvalidResponse,
}

/// Derive the Z.ai business JWT from the raw login access token.
///
/// BigModel and `zai_cn` skip this step: their login token is already the
/// business credential. The JWT is cached by the token manager, never stored.
pub async fn business_jwt(
    transport: &Transport,
    origins: &Origins,
    dns: Dns,
    proxy: Option<&ProxySpec>,
    access_token: &str,
) -> Result<Issued, ExchangeError> {
    let body = serde_json::json!({ "token": access_token });
    let prepared = json_request(
        &format!("{}/api/auth/z/login", origins.zai),
        serde_json::to_vec(&body).map_err(|_| ExchangeError::InvalidResponse)?,
    );
    let (status, answer) = send(transport, &prepared, &[], dns, proxy).await?;
    let data = envelope(status, &answer)?;
    let token = string_field(&data, &["access_token", "accessToken", "token"])
        .ok_or(ExchangeError::InvalidResponse)?;
    let expires_at = match expiry(&data, token) {
        Ok(at) => at,
        // The Z.ai business JWT is commonly issued without any TTL metadata.
        // Cache it for a bounded hour rather than refusing login or keeping it
        // forever; a later exchange renews it. PATs never get this fallback.
        Err(ExchangeError::InvalidResponse) => Timestamp::now()
            .checked_add(SignedDuration::from_hours(1))
            .map_err(|_| ExchangeError::InvalidResponse)?,
        Err(error) => return Err(error),
    };
    Ok(Issued {
        token: Arc::from(token),
        expires_at,
    })
}

/// Locate (or create) the dedicated API key for this account and plan.
///
/// The customer-info call locates the organization and project when the bundle
/// carries none. Team accounts must already carry their selected scope; the
/// official client never auto-selects a team project. Key lookup and creation
/// keep the family-specific authorization form: personal Z.ai uses the business
/// JWT with `Bearer`, BigModel and every team request use the raw login token.
pub async fn key_location(
    transport: &Transport,
    origins: &Origins,
    dns: Dns,
    proxy: Option<&ProxySpec>,
    bundle: &ZcodeOAuth,
    business: &Issued,
) -> Result<KeyLocation, ExchangeError> {
    let origin = origin(origins, bundle.family);
    let prepared = json_request(
        &format!("{origin}/api/biz/customer/getCustomerInfo"),
        Vec::new(),
    );
    let (status, answer) = send(
        transport,
        &prepared,
        &[("authorization", bundle.access_token.clone())],
        dns,
        proxy,
    )
    .await?;
    let customers = envelope(status, &answer)?;
    let (organization_id, project_id) = scope(bundle, &customers)?;
    let keys_path = format!(
        "{origin}/api/biz/v1/organization/{}/projects/{}/api_keys",
        path_segment(&organization_id),
        path_segment(&project_id)
    );
    let management_headers = management_headers(bundle, business, &organization_id, &project_id);
    let list = json_request(&keys_path, Vec::new());
    let (status, answer) = send(transport, &list, &management_headers, dns, proxy).await?;
    let entries = envelope(status, &answer)?;
    let name = api_key_name(bundle.plan).ok_or(ExchangeError::Missing)?;
    if let Some(id) = matching_key(&entries, name, bundle.plan)? {
        return Ok(KeyLocation {
            organization_id,
            project_id,
            api_key_id: id,
        });
    }
    let mut create = serde_json::Map::new();
    create.insert("name".to_owned(), Value::String(name.to_owned()));
    create.insert("usageScene".to_owned(), Value::from(USAGE_SCENE));
    if bundle.plan == Plan::Team {
        create.insert("keyType".to_owned(), Value::from(2));
    }
    let body =
        serde_json::to_vec(&Value::Object(create)).map_err(|_| ExchangeError::InvalidResponse)?;
    let create = json_request(&keys_path, body);
    let (status, answer) = send(transport, &create, &management_headers, dns, proxy).await?;
    let entry = envelope(status, &answer)?;
    let id = matching_key(&entry, name, bundle.plan)?.ok_or(ExchangeError::InvalidResponse)?;
    Ok(KeyLocation {
        organization_id,
        project_id,
        api_key_id: id,
    })
}

/// Mint a project access token against one located key.
///
/// `Bearer` is used for both families here. A non-2xx answer, a missing or
/// empty token, and a token with no usable validity all fail closed.
pub async fn access_token(
    transport: &Transport,
    origins: &Origins,
    dns: Dns,
    proxy: Option<&ProxySpec>,
    bundle: &ZcodeOAuth,
    business: &Issued,
    location: &KeyLocation,
) -> Result<Issued, ExchangeError> {
    let body = serde_json::json!({
        "clientType": "zcode",
        "clientVersion": CLIENT_VERSION,
    });
    let auth = if bundle.family == Family::Zai {
        business.token.as_ref()
    } else {
        bundle.access_token.as_str()
    };
    let prepared = json_request(
        &format!(
            "{}/api/biz/v1/organization/{}/projects/{}/api_keys/{}/access_tokens",
            origin(origins, bundle.family),
            path_segment(&location.organization_id),
            path_segment(&location.project_id),
            path_segment(&location.api_key_id)
        ),
        serde_json::to_vec(&body).map_err(|_| ExchangeError::InvalidResponse)?,
    );
    let headers = [("authorization", format!("Bearer {auth}"))];
    let (status, answer) = send(transport, &prepared, &headers, dns, proxy).await?;
    if status == 404 {
        // The key location is stale; the manager clears the saved id.
        return Err(ExchangeError::Missing);
    }
    let data = envelope(status, &answer)?;
    let token = string_field(&data, &["token", "access_token", "accessToken"])
        .ok_or(ExchangeError::InvalidResponse)?;
    let expires_at = expiry(&data, token)?;
    if expires_at - Timestamp::now() <= SignedDuration::ZERO {
        return Err(ExchangeError::Expired);
    }
    Ok(Issued {
        token: Arc::from(token),
        expires_at,
    })
}

fn origin(origins: &Origins, family: Family) -> &str {
    match family {
        Family::Zai => &origins.zai,
        Family::Bigmodel => &origins.bigmodel,
    }
}

fn json_request(url: &str, body: Vec<u8>) -> Prepared {
    Prepared {
        protocol: TOKEN_PROTOCOL,
        url: url.to_owned(),
        content_type: "application/json",
        body: body.into(),
        stream: false,
        headers: Vec::new(),
        cursor: None,
    }
}

async fn send(
    transport: &Transport,
    prepared: &Prepared,
    headers: &[(&'static str, String)],
    dns: Dns,
    proxy: Option<&ProxySpec>,
) -> Result<(u16, Vec<u8>), ExchangeError> {
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let response = transport
        .send_with_headers_with_proxy(prepared, dns, headers, &[], proxy, deadline)
        .await
        .map_err(classify_transport)?;
    let status = response.status().as_u16();
    let body = transport
        .read_body(response, MAX_BODY, deadline)
        .await
        .map_err(classify_transport)?;
    Ok((status, body))
}

fn classify_transport(error: TransportError) -> ExchangeError {
    match error {
        TransportError::Connect | TransportError::Timeout | TransportError::ClientGone => {
            ExchangeError::Unavailable
        }
        TransportError::Status { status, .. } if status == 401 || status == 403 => {
            ExchangeError::Expired
        }
        TransportError::Status { status, .. } if status == 429 || (500..600).contains(&status) => {
            ExchangeError::Unavailable
        }
        TransportError::Status { status: 404, .. } => ExchangeError::Missing,
        TransportError::Status { .. }
        | TransportError::InvalidBody
        | TransportError::BodyTooLarge => ExchangeError::InvalidResponse,
    }
}

/// Check the vendor's envelope. `code` is accepted as a number or a string,
/// and 200 is accepted alongside 0; every other business code is a verdict.
fn envelope(status: u16, body: &[u8]) -> Result<Value, ExchangeError> {
    if !(200..300).contains(&status) {
        return Err(match status {
            401 | 403 => ExchangeError::Expired,
            404 => ExchangeError::Missing,
            429 => ExchangeError::Unavailable,
            500..=599 => ExchangeError::Unavailable,
            _ => ExchangeError::InvalidResponse,
        });
    }
    let parsed: Value = serde_json::from_slice(body).map_err(|_| ExchangeError::InvalidResponse)?;
    let Some(code) = parsed.get("code") else {
        return Err(ExchangeError::InvalidResponse);
    };
    let ok = code.as_i64() == Some(0)
        || code
            .as_str()
            .is_some_and(|text| matches!(text, "0" | "200"))
        || code.as_u64() == Some(200);
    if !ok {
        // 3004 is the same "start a new login" verdict as the OAuth poll.
        return Err(ExchangeError::Missing);
    }
    let data = parsed
        .get("data")
        .cloned()
        .ok_or(ExchangeError::InvalidResponse)?;
    Ok(data)
}

fn string_field<'a>(value: &'a Value, names: &[&str]) -> Option<&'a str> {
    names
        .iter()
        .filter_map(|name| value.get(*name))
        .find_map(Value::as_str)
        .filter(|text| !text.trim().is_empty())
}

fn expiry(data: &Value, token: &str) -> Result<Timestamp, ExchangeError> {
    for name in [
        "expires_in",
        "expiresIn",
        "expireIn",
        "expiresInSeconds",
        "ttl",
    ] {
        if let Some(seconds) = data.get(name).and_then(Value::as_i64)
            && seconds > 0
        {
            return Timestamp::now()
                .checked_add(SignedDuration::from_secs(seconds))
                .map_err(|_| ExchangeError::InvalidResponse);
        }
    }
    for name in ["expires_at", "expiresAt", "expireTime", "expirationTime"] {
        if let Some(text) = data.get(name).and_then(Value::as_str)
            && let Ok(at) = text.parse::<Timestamp>()
        {
            return Ok(at);
        }
    }
    // The business JWT can carry no TTL metadata at all. Its own `exp` is then
    // the only evidence; a PAT with no TTL is refused rather than cached forever.
    crate::upstream::cursor_tokens::jwt_expiry(token).ok_or(ExchangeError::InvalidResponse)
}

/// Resolve the organization/project a key is scoped to.
fn scope(bundle: &ZcodeOAuth, customers: &Value) -> Result<(String, String), ExchangeError> {
    if let (Some(org), Some(project)) = (
        bundle
            .organization_id
            .as_deref()
            .filter(|id| !id.trim().is_empty()),
        bundle
            .project_id
            .as_deref()
            .filter(|id| !id.trim().is_empty()),
    ) {
        return Ok((org.to_owned(), project.to_owned()));
    }
    if bundle.plan == Plan::Team {
        return Err(ExchangeError::Missing);
    }
    let organizations = customers
        .get("organizations")
        .and_then(Value::as_array)
        .ok_or(ExchangeError::InvalidResponse)?;
    let mut fallback: Option<(String, String)> = None;
    for org in organizations {
        let Some(org_id) = string_field(org, &["organizationId", "organization_id"]) else {
            continue;
        };
        let projects = org
            .get("projects")
            .and_then(Value::as_array)
            .into_iter()
            .flatten();
        for project in projects {
            let Some(project_id) = string_field(project, &["projectId", "project_id"]) else {
                continue;
            };
            let team = project
                .get("projectType")
                .and_then(|value| value.as_str().or_else(|| value.as_i64().map(|_| "2")))
                .is_some_and(|kind| kind.trim() == "2");
            if team {
                continue;
            }
            let preferred = string_field(org, &["name"]).is_some_and(|name| name.contains("默认"))
                && string_field(project, &["name"]).is_some_and(|name| name.contains("默认"));
            let candidate = (org_id.to_owned(), project_id.to_owned());
            if preferred {
                return Ok(candidate);
            }
            fallback.get_or_insert(candidate);
        }
    }
    fallback.ok_or(ExchangeError::Missing)
}

/// Management requests keep the family-specific legacy authorization form:
/// only personal Z.ai uses the business JWT as `Bearer`; BigModel and all team
/// requests use the raw login token, and BigModel teams name their scope.
fn management_headers(
    bundle: &ZcodeOAuth,
    business: &Issued,
    organization_id: &str,
    project_id: &str,
) -> Vec<(&'static str, String)> {
    let mut headers = if bundle.plan == Plan::Team || bundle.family == Family::Bigmodel {
        vec![("authorization", bundle.access_token.clone())]
    } else {
        vec![("authorization", format!("Bearer {}", business.token))]
    };
    if bundle.plan == Plan::Team && bundle.family == Family::Bigmodel {
        headers.push(("bigmodel-organization", organization_id.to_owned()));
        headers.push(("bigmodel-project", project_id.to_owned()));
    }
    headers
}

/// Find the dedicated key by its display name and, for teams, its key type.
/// A matching entry with no id is a hard failure: creating a second key with
/// the same name would leave two authorities for one account.
fn matching_key(entries: &Value, name: &str, plan: Plan) -> Result<Option<String>, ExchangeError> {
    let list: Vec<&Value> = match entries {
        Value::Array(items) => items.iter().collect(),
        Value::Object(object) => ["keys", "apiKeys", "items", "list", "data"]
            .iter()
            .filter_map(|key| object.get(*key))
            .filter_map(Value::as_array)
            .flat_map(|items| items.iter())
            .collect(),
        _ => Vec::new(),
    };
    let mut match_without_id = false;
    for item in list {
        let Some(item_name) = string_field(item, &["name", "keyName"]) else {
            continue;
        };
        if item_name.trim() != name {
            continue;
        }
        if plan == Plan::Team
            && !item
                .get("keyType")
                .is_some_and(|kind| kind.as_i64() == Some(2) || kind.as_str() == Some("2"))
        {
            continue;
        }
        if let Some(id) = string_field(item, &["apiKey", "api_key", "id", "keyId", "apiKeyId"]) {
            return Ok(Some(id.to_owned()));
        }
        match_without_id = true;
    }
    if match_without_id {
        return Err(ExchangeError::InvalidResponse);
    }
    // A create response is a single object rather than a list.
    if (plan != Plan::Team
        || entries
            .get("keyType")
            .is_some_and(|kind| kind.as_i64() == Some(2) || kind.as_str() == Some("2")))
        && let Some(id) = string_field(entries, &["apiKey", "api_key", "id", "keyId", "apiKeyId"])
        && entries.get("name").and_then(Value::as_str) == Some(name)
    {
        return Ok(Some(id.to_owned()));
    }
    Ok(None)
}

/// Percent-encode one path segment so an opaque vendor id can never alter the
/// request path or smuggle a query into it.
fn path_segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
