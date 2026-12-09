use std::time::Duration;

use jiff::SignedDuration;
use jiff::Timestamp;

use crate::protocol::Prepared;
use crate::upstream::Dns;
use crate::upstream::ProxySpec;
use crate::upstream::transport::Transport;

use crate::capabilities::workbuddy::Build;
use crate::capabilities::workbuddy::validate_base_origin;
use crate::capabilities::workbuddy::validate_login_url;

use super::meter::MeterRequest;
use super::oauth::WorkbuddyOAuth;
use super::oauth::jwt_expires_at;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_BODY: usize = 256 << 10;

/// Build identity for the WorkBuddy plugin client. The known desktop builds
/// are `workbuddy`/`5.9.3` (China) and `workbuddy-ai`/`5.9.3` (international).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuildInfo {
    pub platform: &'static str,
    pub app: &'static str,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WorkbuddyError {
    #[error("{operation}: WorkBuddy backend could not be reached")]
    Transport { operation: &'static str },
    #[error("WorkBuddy backend returned an error envelope")]
    Envelope { code: i64 },
    #[error("{operation}: WorkBuddy response had an invalid shape")]
    Shape { operation: &'static str },
    #[error("{operation}: WorkBuddy protocol error")]
    Protocol { operation: String },
}

/// Extract and validate the WorkBuddy response envelope, returning its data.
pub fn envelope(text: &str) -> Result<serde_json::Value, WorkbuddyError> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|_| WorkbuddyError::Shape {
            operation: "envelope",
        })?;
    let object = value.as_object().ok_or(WorkbuddyError::Shape {
        operation: "envelope",
    })?;
    let code = object
        .get("code")
        .and_then(serde_json::Value::as_i64)
        .ok_or(WorkbuddyError::Shape {
            operation: "envelope",
        })?;
    if code != 0 {
        tracing::warn!(code, "WorkBuddy backend returned an error envelope");
        return Err(WorkbuddyError::Envelope { code });
    }
    object.get("data").cloned().ok_or(WorkbuddyError::Shape {
        operation: "envelope",
    })
}

/// What one token poll returned.
pub enum TokenPoll {
    Pending,
    Ready(Box<WorkbuddyOAuth>),
}

/// What one account poll returned.
pub enum AccountPoll {
    Pending,
    Ready {
        uid: String,
        account_name: Option<String>,
    },
}

/// Login URL and vendor state returned by [`Client::start`].
pub struct LoginStart {
    pub state: String,
    pub auth_url: String,
}

/// Stateless WorkBuddy HTTP client using Cardinal's bounded transport.
pub struct Client {
    transport: Transport,
    dns: Dns,
}

impl Client {
    pub fn new(transport: Transport, dns: Dns) -> Self {
        Self { transport, dns }
    }

    pub(crate) fn with_dns(&self, dns: Dns) -> Self {
        Self {
            transport: self.transport.clone(),
            dns,
        }
    }

    /// Start a browser login using the requested desktop build identity.
    pub async fn start(
        &self,
        base: &str,
        build: BuildInfo,
        proxy: Option<&ProxySpec>,
    ) -> Result<LoginStart, WorkbuddyError> {
        validate_base(base, build)?;
        let data = self
            .call(
                "auth/state",
                &format!("{}/v2/plugin/auth/state", trim_base(base)),
                serde_json::json!({}),
                plugin_headers(build, None, None),
                vec![("platform", build.platform.to_owned())],
                proxy,
            )
            .await?;
        let state = text_field(&data, "state", "auth/state")?;
        let auth_url = text_field(&data, "authUrl", "auth/state")?;
        let Some(selected) = Build::for_platform(build.platform) else {
            return Err(invalid_host("WorkBuddy build"));
        };
        if !validate_login_url(selected, &auth_url) {
            return Err(invalid_host("authUrl"));
        }
        let auth_url = decorate_login_url(
            &auth_url,
            build.app,
            &uuid::Uuid::new_v4().simple().to_string(),
        )?;
        Ok(LoginStart { state, auth_url })
    }

    /// Poll a token. A refresh token is required here even though the vendor
    /// sometimes omits it: Cardinal persists bundles that can refresh, so an
    /// incomplete answer is rejected rather than stored.
    pub async fn poll_token(
        &self,
        base: &str,
        build: BuildInfo,
        state: &str,
        proxy: Option<&ProxySpec>,
    ) -> Result<TokenPoll, WorkbuddyError> {
        validate_base(base, build)?;
        let result = self
            .call_get(
                "auth/token",
                &format!("{}/v2/plugin/auth/token", trim_base(base)),
                plugin_headers(build, None, None),
                vec![("state", state.to_owned())],
                proxy,
            )
            .await;
        let data = match result {
            Ok(data) => data,
            Err(WorkbuddyError::Envelope { code: 11217, .. }) => return Ok(TokenPoll::Pending),
            Err(error) => return Err(error),
        };
        token_from(&data, build, Timestamp::now()).map(|bundle| TokenPoll::Ready(Box::new(bundle)))
    }

    /// Poll the account identity associated with an access token.
    pub async fn poll_account(
        &self,
        base: &str,
        build: BuildInfo,
        state: &str,
        access_token: &str,
        proxy: Option<&ProxySpec>,
    ) -> Result<AccountPoll, WorkbuddyError> {
        validate_base(base, build)?;
        let result = self
            .call_get(
                "login/account",
                &format!("{}/v2/plugin/login/account", trim_base(base)),
                plugin_headers(
                    build,
                    Some(access_token),
                    Some(endpoint_host(
                        Build::for_platform(build.platform)
                            .ok_or_else(|| invalid_host("WorkBuddy build"))?,
                    )),
                ),
                vec![("state", state.to_owned())],
                proxy,
            )
            .await;
        let data = match result {
            Ok(data) => data,
            Err(WorkbuddyError::Envelope { code: 12151, .. }) => return Ok(AccountPoll::Pending),
            Err(error) => return Err(error),
        };
        let uid = account_from(&data)?;
        let account_name = account_name_from(&data, &uid);
        Ok(AccountPoll::Ready { uid, account_name })
    }

    /// Fetch the human-readable account name for an already-authenticated
    /// bundle. Unlike `login/account` this endpoint needs no login `state`, so
    /// it can backfill the name of a key stored before `account_name` existed.
    /// Best-effort: the caller ignores any error and keeps the stored name.
    pub async fn fetch_display_name(
        &self,
        build: Build,
        access_token: &str,
        domain: Option<&str>,
        proxy: Option<&ProxySpec>,
    ) -> Result<String, WorkbuddyError> {
        let base = build.endpoint();
        let data = self
            .call_get(
                "plugin/account",
                &format!("{}/v2/plugin/account", trim_base(base)),
                plugin_headers(
                    BuildInfo {
                        platform: build.platform(),
                        app: build.app(),
                    },
                    Some(access_token),
                    domain,
                ),
                Vec::new(),
                proxy,
            )
            .await?;
        let uid = text_field(&data, "uid", "plugin/account")?;
        account_name_from(&data, &uid).ok_or(WorkbuddyError::Shape {
            operation: "plugin/account",
        })
    }

    /// Refresh the current bundle, merging omitted token and identity fields
    /// exactly as the vendor client does: returned non-empty values win, while
    /// omitted refresh/domain/type/expiry values remain from `current`.
    pub async fn refresh(
        &self,
        base: &str,
        current: &WorkbuddyOAuth,
        proxy: Option<&ProxySpec>,
    ) -> Result<WorkbuddyOAuth, WorkbuddyError> {
        let build = crate::capabilities::workbuddy::host_build_from_value(base)
            .ok_or_else(|| invalid_host("WorkBuddy base URL"))?;
        if !validate_base_origin(build, base) {
            return Err(invalid_host("WorkBuddy base URL"));
        }
        let domain = current
            .domain
            .as_deref()
            .map(|domain| {
                crate::capabilities::workbuddy::normalize_credential_origin(build, domain)
                    .ok_or_else(|| invalid_host("stored OAuth domain"))
            })
            .transpose()?;
        let data = self
            .call_raw(
                "auth/token/refresh",
                &format!("{}/v2/plugin/auth/token/refresh", trim_base(base)),
                serde_json::json!({}),
                vec![
                    ("x-refresh-token", current.refresh_token.clone()),
                    ("x-auth-refresh-source", "plugin".to_owned()),
                    (
                        "x-domain",
                        domain
                            .as_deref()
                            .unwrap_or_else(|| endpoint_host(build))
                            .to_owned(),
                    ),
                ],
                Vec::new(),
                proxy,
            )
            .await?;
        merge_refresh(&data, current, build, domain.as_deref(), Timestamp::now())
    }

    /// Whether the billing meter also answers HTTP 401 for this account.
    ///
    /// WorkBuddy's front door sometimes refuses an oversized chat with a
    /// connection reset or answers a refused sign-in with an empty 550. Only
    /// this second opinion turns those into an authentication failure; every
    /// other answer, network failure or shape problem is not a refusal. The
    /// body is discarded here, and neither token nor vendor text is logged.
    pub async fn billing_refused(
        &self,
        build: Build,
        current: &WorkbuddyOAuth,
        proxy: Option<&ProxySpec>,
    ) -> bool {
        let Some(meter) = MeterRequest::new(&self.transport, self.dns, proxy, current, build)
        else {
            return false;
        };
        match meter
            .post(
                "/billing/meter/get-user-resource-summary",
                &serde_json::json!({}),
                REQUEST_TIMEOUT,
                MAX_BODY,
            )
            .await
        {
            Ok(reply) => reply.status == reqwest::StatusCode::UNAUTHORIZED.as_u16(),
            Err(_) => false,
        }
    }

    async fn call(
        &self,
        operation: &'static str,
        url: &str,
        body: serde_json::Value,
        headers: Vec<(&'static str, String)>,
        query: Vec<(&'static str, String)>,
        proxy: Option<&ProxySpec>,
    ) -> Result<serde_json::Value, WorkbuddyError> {
        self.call_raw(operation, url, body, headers, query, proxy)
            .await
    }

    async fn call_raw(
        &self,
        operation: &'static str,
        url: &str,
        body: serde_json::Value,
        headers: Vec<(&'static str, String)>,
        query: Vec<(&'static str, String)>,
        proxy: Option<&ProxySpec>,
    ) -> Result<serde_json::Value, WorkbuddyError> {
        let prepared = Prepared {
            protocol: crate::protocol::ProtocolId::OpenAiChat,
            url: url.to_owned(),
            content_type: "application/json",
            body: bytes::Bytes::from(body.to_string()),
            stream: false,
            headers: Vec::new(),
            cursor: None,
        };
        let deadline = std::time::Instant::now() + REQUEST_TIMEOUT;
        let response = self
            .transport
            .send_with_headers_with_proxy(&prepared, self.dns, &headers, &query, proxy, deadline)
            .await
            .map_err(|_| WorkbuddyError::Transport { operation })?;
        self.finish(operation, response, deadline).await
    }

    /// GET variant for the browser-login poll endpoints. The vendor answers
    /// POST to `auth/token` and `login/account` with 404; the desktop client
    /// polls them with GET, so token/account polling must use this path while
    /// state creation and refresh stay POST.
    async fn call_get(
        &self,
        operation: &'static str,
        url: &str,
        headers: Vec<(&'static str, String)>,
        query: Vec<(&'static str, String)>,
        proxy: Option<&ProxySpec>,
    ) -> Result<serde_json::Value, WorkbuddyError> {
        let deadline = std::time::Instant::now() + REQUEST_TIMEOUT;
        let response = self
            .transport
            .send_get_with_headers_with_proxy(url, self.dns, &headers, &query, proxy, deadline)
            .await
            .map_err(|_| WorkbuddyError::Transport { operation })?;
        self.finish(operation, response, deadline).await
    }

    async fn finish(
        &self,
        operation: &'static str,
        response: reqwest::Response,
        deadline: std::time::Instant,
    ) -> Result<serde_json::Value, WorkbuddyError> {
        let status = response.status();
        let body = self
            .transport
            .read_body(response, MAX_BODY, deadline)
            .await
            .map_err(|_| WorkbuddyError::Transport { operation })?;
        if !status.is_success() {
            return Err(WorkbuddyError::Protocol {
                operation: format!("{operation} returned HTTP {}", status.as_u16()),
            });
        }
        let text = std::str::from_utf8(&body).map_err(|_| WorkbuddyError::Shape { operation })?;
        envelope(text)
    }
}

/// Add the desktop login page's browser parameters to a vendor-authored URL.
///
/// WorkBuddy's own client and the reference plugin append `version` (the
/// desktop app version, which gates sign-in options such as WeCom) and
/// `loginSessionId` before opening the page. The vendor's bare `authUrl` omits
/// both. This function is called only after [`validate_login_url`] has pinned
/// the URL to an allowed HTTPS login host, so it only appends query pairs and
/// cannot widen the SSRF boundary.
fn decorate_login_url(
    auth_url: &str,
    app: &str,
    session_id: &str,
) -> Result<String, WorkbuddyError> {
    let mut url = reqwest::Url::parse(auth_url.trim()).map_err(|_| WorkbuddyError::Shape {
        operation: "auth/state",
    })?;
    url.query_pairs_mut()
        .append_pair("version", app)
        .append_pair("loginSessionId", session_id);
    Ok(url.to_string())
}

fn trim_base(base: &str) -> &str {
    base.trim_end_matches('/')
}

fn plugin_headers(
    build: BuildInfo,
    bearer: Option<&str>,
    domain: Option<&str>,
) -> Vec<(&'static str, String)> {
    let mut headers = vec![
        ("accept", "application/json".to_owned()),
        ("user-agent", format!("WorkBuddy/{}", build.app)),
        ("x-no-user-id", "true".to_owned()),
        ("x-no-enterprise-id", "true".to_owned()),
        ("x-no-department-info", "true".to_owned()),
    ];
    if bearer.is_none() {
        headers.push(("x-no-authorization", "true".to_owned()));
    }
    if let Some(token) = bearer {
        headers.push(("authorization", format!("Bearer {token}")));
    }
    if let Some(domain) = domain {
        headers.push(("x-domain", domain.to_owned()));
    }
    headers
}

fn endpoint_host(build: Build) -> &'static str {
    match build {
        Build::China => "copilot.tencent.com",
        Build::International => "www.workbuddy.ai",
    }
}

fn validate_base(base: &str, build: BuildInfo) -> Result<(), WorkbuddyError> {
    let Some(selected) = Build::for_platform(build.platform) else {
        return Err(invalid_host("WorkBuddy build"));
    };
    if !validate_base_origin(selected, base) {
        return Err(invalid_host("WorkBuddy base URL"));
    }
    Ok(())
}

fn invalid_host(what: &'static str) -> WorkbuddyError {
    WorkbuddyError::Protocol {
        operation: format!("{what} is not an allowed HTTPS host"),
    }
}

fn text_field(
    data: &serde_json::Value,
    field: &'static str,
    operation: &'static str,
) -> Result<String, WorkbuddyError> {
    data.get(field)
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
        .ok_or(WorkbuddyError::Shape { operation })
}

fn epoch_field(
    data: &serde_json::Value,
    absolute: &str,
    relative: &str,
    now: Timestamp,
) -> Result<Option<Timestamp>, ()> {
    if let Some(value) = data.get(absolute).and_then(number_value)
        && value > 0
    {
        let millis = if value > 10_000_000_000 {
            value
        } else {
            value.checked_mul(1000).ok_or(())?
        };
        return Ok(Timestamp::from_millisecond(millis).ok());
    }
    let Some(seconds) = data.get(relative).and_then(number_value).filter(|v| *v > 0) else {
        return Ok(None);
    };
    now.checked_add(SignedDuration::from_secs(seconds))
        .map(Some)
        .map_err(|_| ())
}

fn number_value(value: &serde_json::Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))
}

fn token_from(
    data: &serde_json::Value,
    build: BuildInfo,
    now: Timestamp,
) -> Result<WorkbuddyOAuth, WorkbuddyError> {
    let access_token = text_field(data, "accessToken", "auth/token")?;
    let refresh_token = text_field(data, "refreshToken", "auth/token")?;
    let expires_at = epoch_field(data, "expiresAt", "expiresIn", now)
        .map_err(|_| WorkbuddyError::Shape {
            operation: "auth/token",
        })?
        .ok_or(WorkbuddyError::Shape {
            operation: "auth/token",
        })?;
    let selected =
        Build::for_platform(build.platform).ok_or_else(|| invalid_host("WorkBuddy build"))?;
    let domain = optional_text(data, "domain")
        .map(|domain| {
            crate::capabilities::workbuddy::normalize_credential_origin(selected, &domain)
                .ok_or_else(|| invalid_host("OAuth domain"))
        })
        .transpose()?;
    Ok(WorkbuddyOAuth {
        access_token,
        refresh_token,
        expires_at,
        refresh_expires_at: epoch_field(data, "refreshExpiresAt", "refreshExpiresIn", now)
            .map_err(|_| WorkbuddyError::Shape {
                operation: "auth/token",
            })?,
        uid: String::new(),
        account_name: None,
        domain: domain.or_else(|| Some(endpoint_host(selected).to_owned())),
        token_type: optional_text(data, "tokenType"),
        enterprise_id: optional_text(data, "enterpriseId"),
    })
}

fn merge_refresh(
    data: &serde_json::Value,
    current: &WorkbuddyOAuth,
    build: Build,
    current_domain: Option<&str>,
    now: Timestamp,
) -> Result<WorkbuddyOAuth, WorkbuddyError> {
    let access_token = text_field(data, "accessToken", "auth/token/refresh")?;
    let refresh_token =
        optional_text(data, "refreshToken").unwrap_or_else(|| current.refresh_token.clone());
    let rotated_refresh = refresh_token != current.refresh_token;
    let expires_at = epoch_field(data, "expiresAt", "expiresIn", now)
        .map_err(|_| WorkbuddyError::Shape {
            operation: "auth/token/refresh",
        })?
        .unwrap_or(current.expires_at);
    let refresh_expires_at = epoch_field(data, "refreshExpiresAt", "refreshExpiresIn", now)
        .map_err(|_| WorkbuddyError::Shape {
            operation: "auth/token/refresh",
        })?
        .or_else(|| {
            if rotated_refresh {
                jwt_expires_at(&refresh_token)
            } else {
                current.refresh_expires_at
            }
        });
    let domain = optional_text(data, "domain")
        .as_deref()
        .or(current_domain)
        .and_then(|domain| {
            crate::capabilities::workbuddy::normalize_credential_origin(build, domain)
        });
    if domain.is_none() {
        return Err(invalid_host("OAuth domain"));
    }
    Ok(WorkbuddyOAuth {
        access_token,
        refresh_token,
        expires_at,
        refresh_expires_at,
        uid: current.uid.clone(),
        account_name: current.account_name.clone(),
        domain,
        token_type: optional_text(data, "tokenType").or_else(|| current.token_type.clone()),
        enterprise_id: current.enterprise_id.clone(),
    })
}

fn optional_text(data: &serde_json::Value, field: &str) -> Option<String> {
    data.get(field)
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

fn account_from(data: &serde_json::Value) -> Result<String, WorkbuddyError> {
    text_field(data, "uid", "login/account")
}

/// Build the human-readable account name shown on the key card, following the
/// vendor client's own rule: nickname, then phone number, then uid; an
/// enterprise account appends ` · <enterprise name>` (or the enterprise id's
/// last 6 digits when it names none). The uid stays in its own field for
/// request headers and account identity — this string is display-only.
fn account_name_from(data: &serde_json::Value, uid: &str) -> Option<String> {
    let person = optional_text(data, "nickname")
        .or_else(|| optional_text(data, "phoneNumber"))
        .unwrap_or_else(|| uid.to_owned());
    let enterprise = optional_text(data, "enterpriseId").map(|enterprise_id| {
        optional_text(data, "enterpriseName").unwrap_or_else(|| {
            let tail: String = enterprise_id
                .chars()
                .rev()
                .take(6)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            format!("enterprise {tail}")
        })
    });
    Some(match enterprise {
        Some(enterprise) => format!("{person} · {enterprise}"),
        None => person,
    })
}
