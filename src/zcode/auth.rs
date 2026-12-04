// ZCode's own login protocol: init, poll, profile and team candidates.
//
// This module owns vendor HTTP only. It never reads local ZCode credential
// files, never writes to the database and never mutates a login session. Every
// request uses the fixed overseas encrypted resolver and an explicitly
// validated proxy; there is no environment or system-DNS fallback.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::RwLock;
use std::time::Duration;

use jiff::SignedDuration;
use jiff::Timestamp;
use reqwest::Method;
use reqwest::StatusCode;
use serde_json::Value;

use cardinal_api::admin::ZcodeTeamCandidate;

use crate::upstream::ProxySpec;
use crate::upstream::dns::HickoryResolver;
use crate::upstream::dns::Resolvers;
use crate::zcode::BigModelLink;
use crate::zcode::LoginProvider;

const API_ORIGIN: &str = "https://zcode.z.ai";
const INIT_PATH: &str = "/api/v1/oauth/cli/init";
const POLL_PREFIX: &str = "/api/v1/oauth/cli/poll/";
const PROFILE_PATH: &str = "/api/v1/oauth/profile";
const CUSTOMER_INFO_PATH: &str = "/api/biz/customer/getCustomerInfo";

const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const RETRY_ATTEMPTS: u8 = 3;
const RETRY_PAUSE: Duration = Duration::from_millis(200);
const MAX_BODY: usize = 1 << 20;
const MAX_LIFETIME_SECS: i64 = 5 * 60;
const MAX_POLL_INTERVAL_SECS: u64 = 30;
const FLOW_EXPIRED: i64 = 3004;

/// Why a vendor call could not produce a usable login.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    #[error("ZCode login service is unavailable")]
    Transport { operation: &'static str },
    #[error("ZCode login session is no longer valid; start a new login")]
    FlowExpired,
    #[error("ZCode login service rejected the request")]
    Envelope { operation: &'static str, code: i64 },
    #[error("ZCode login response had an invalid shape ({operation})")]
    Shape { operation: &'static str },
    #[error("ZCode account link does not belong to the signed-in user")]
    LinkMismatch,
    #[error("ZCode login requires a linked BigModel account")]
    MissingLink,
}

/// What `init` returned, reduced to the fields the login registry needs.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginInit {
    pub flow_id: String,
    pub authorize_url: String,
    pub poll_token: String,
    pub expires_at: Timestamp,
    pub poll_interval_sec: u64,
    pub lifetime_secs: u64,
}

/// The signed-in ZCode identity. Only display fields travel to the GUI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZcodeUser {
    pub account_id: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
}

/// Everything a ready poll yields. Secrets stay inside this module's callers;
/// `Debug` is deliberately omitted so a stray log cannot print a token.
pub struct ReadyLogin {
    pub zcode_jwt: String,
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: Option<Timestamp>,
    pub user: ZcodeUser,
    pub linked_bigmodel: Option<BigModelLink>,
}

/// The profile response for a `zai_cn` JWT, including any linked BigModel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    pub user: ZcodeUser,
    pub linked_bigmodel: Option<BigModelLink>,
}

/// The one-call request description, grouped to keep `request` focused.
struct Request<'a> {
    operation: &'static str,
    method: Method,
    url: &'a str,
    auth: Option<(&'a str, &'a str)>,
    body: Option<&'a Value>,
    proxy: Option<&'a ProxySpec>,
}

/// What one poll returned.
pub enum PollVerdict {
    Pending,
    Ready(Box<ReadyLogin>),
}

/// The process's stateless client. `None` resolver means fail closed.
pub struct Client {
    overseas: Option<Arc<HickoryResolver>>,
    clients: RwLock<HashMap<String, reqwest::Client>>,
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Client {
    #[must_use]
    pub fn new() -> Self {
        let overseas = match Resolvers::new() {
            Ok(resolvers) => Some(Arc::clone(
                resolvers.resolver(crate::upstream::Dns::Overseas),
            )),
            Err(error) => {
                tracing::warn!(%error, "ZCode login client unavailable: encrypted resolver setup failed");
                None
            }
        };
        Self {
            overseas,
            clients: RwLock::new(HashMap::new()),
        }
    }
}

static SHARED: OnceLock<Client> = OnceLock::new();

/// One client serves every login in the process: the resolver is built once and
/// connections are pooled per validated proxy identity.
#[must_use]
pub fn shared() -> &'static Client {
    SHARED.get_or_init(Client::new)
}

/// 32 random bytes in hex, sent verbatim as the `init` and `poll` bearer.
pub fn new_poll_token() -> Result<String, AuthError> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| AuthError::Transport {
        operation: "poll token",
    })?;
    Ok(hex::encode(bytes))
}

impl Client {
    /// Start a server-side login. `zai_cn` must use the authorize URL returned
    /// by the server; the client never synthesizes one.
    pub async fn init(
        &self,
        provider: LoginProvider,
        poll_token: &str,
        proxy: Option<&ProxySpec>,
    ) -> Result<LoginInit, AuthError> {
        let body = serde_json::json!({ "provider": provider.as_str() });
        let bearer = format!("Bearer {poll_token}");
        let url = format!("{API_ORIGIN}{INIT_PATH}");
        let bytes = self
            .request(Request {
                operation: "init",
                method: Method::POST,
                url: &url,
                auth: Some(("authorization", bearer.as_str())),
                body: Some(&body),
                proxy,
            })
            .await?;
        let data = envelope(&bytes, "init")?;
        let flow_id = required_str(&data, "flow_id", "init")?;
        validate_flow_id(flow_id)?;
        let authorize_url = required_str(&data, "authorize_url", "init")?;
        validate_authorize_url(authorize_url)?;
        // The server may pin the poll bearer in the init answer. Later polls
        // must use that value, falling back to the locally generated token only
        // when the server omits it.
        let poll_token = match data.get("poll_token") {
            Some(value) => {
                let text = value.as_str().ok_or(AuthError::Shape {
                    operation: "poll token",
                })?;
                validate_poll_token(text)?;
                text.to_owned()
            }
            None => poll_token.to_owned(),
        };
        let expires_at = timestamp_field(&data, "expires_at", "init")?;
        let server_time = match data.get("server_time") {
            Some(value) => timestamp_value(value, "init")?,
            None => Timestamp::now(),
        };
        let lifetime = (expires_at - server_time).as_secs();
        if lifetime <= 0 {
            return Err(AuthError::Shape { operation: "init" });
        }
        let poll_interval_sec = match data.get("poll_interval_sec") {
            Some(Value::Number(number)) => number.as_u64(),
            _ => None,
        }
        .filter(|seconds| *seconds > 0)
        .map(|seconds| seconds.min(MAX_POLL_INTERVAL_SECS))
        .ok_or(AuthError::Shape { operation: "init" })?;
        Ok(LoginInit {
            flow_id: flow_id.to_owned(),
            authorize_url: authorize_url.to_owned(),
            poll_token,
            expires_at,
            poll_interval_sec,
            lifetime_secs: lifetime.min(MAX_LIFETIME_SECS) as u64,
        })
    }

    /// One poll. A pending answer keeps the session waiting; code 3004 and any
    /// other business error are explicit failures, never retries.
    pub async fn poll(
        &self,
        flow_id: &str,
        poll_token: &str,
        provider: LoginProvider,
        proxy: Option<&ProxySpec>,
    ) -> Result<PollVerdict, AuthError> {
        validate_flow_id(flow_id)?;
        let bearer = format!("Bearer {poll_token}");
        let url = format!("{API_ORIGIN}{POLL_PREFIX}{flow_id}");
        let bytes = self
            .request(Request {
                operation: "poll",
                method: Method::GET,
                url: &url,
                auth: Some(("authorization", bearer.as_str())),
                body: None,
                proxy,
            })
            .await?;
        let data = envelope(&bytes, "poll")?;
        let status = data
            .get("status")
            .or_else(|| data.get("state"))
            .and_then(Value::as_str)
            .ok_or(AuthError::Shape { operation: "poll" })?;
        match status {
            "pending" | "waiting" => Ok(PollVerdict::Pending),
            "ready" | "success" | "completed" => {
                ready_login(&data, provider).map(|ready| PollVerdict::Ready(Box::new(ready)))
            }
            _ => Err(AuthError::Shape { operation: "poll" }),
        }
    }

    /// `zai_cn` identifies itself with the ZCode JWT, not a provider token.
    /// The profile also carries the BigModel link a paid CN plan needs.
    pub async fn profile(
        &self,
        jwt: &str,
        proxy: Option<&ProxySpec>,
    ) -> Result<Profile, AuthError> {
        let bearer = format!("Bearer {jwt}");
        let url = format!("{API_ORIGIN}{PROFILE_PATH}");
        let bytes = self
            .request(Request {
                operation: "profile",
                method: Method::GET,
                url: &url,
                auth: Some(("authorization", bearer.as_str())),
                body: None,
                proxy,
            })
            .await?;
        let data = envelope(&bytes, "profile")?;
        Ok(Profile {
            user: user_from(&data, "profile")?,
            linked_bigmodel: linked_bigmodel(&data, "profile")?,
        })
    }

    /// Team candidates for a ready login. The customer-info endpoint wants the
    /// login token raw, without the Bearer scheme.
    pub async fn team_candidates(
        &self,
        login_token: &str,
        proxy: Option<&ProxySpec>,
    ) -> Result<Vec<ZcodeTeamCandidate>, AuthError> {
        let url = format!("{API_ORIGIN}{CUSTOMER_INFO_PATH}");
        let bytes = self
            .request(Request {
                operation: "team candidates",
                method: Method::GET,
                url: &url,
                auth: Some(("authorization", login_token)),
                body: None,
                proxy,
            })
            .await?;
        let data = envelope(&bytes, "team candidates")?;
        let organizations =
            data.get("organizations")
                .and_then(Value::as_array)
                .ok_or(AuthError::Shape {
                    operation: "team candidates",
                })?;
        let mut candidates = Vec::new();
        for organization in organizations {
            let organization_id = field_text(organization, "organizationId")
                .or_else(|| field_text(organization, "organization_id"))
                .or_else(|| field_text(organization, "id"));
            let Some(organization_id) = organization_id else {
                continue;
            };
            let projects = organization
                .get("projects")
                .and_then(Value::as_array)
                .ok_or(AuthError::Shape {
                    operation: "team candidates",
                })?;
            for project in projects {
                if project
                    .get("projectType")
                    .or_else(|| project.get("project_type"))
                    .and_then(Value::as_str)
                    != Some("2")
                {
                    continue;
                }
                let project_id = field_text(project, "projectId")
                    .or_else(|| field_text(project, "project_id"))
                    .or_else(|| field_text(project, "id"))
                    .ok_or(AuthError::Shape {
                        operation: "team candidates",
                    })?;
                candidates.push(ZcodeTeamCandidate {
                    organization_id: organization_id.to_owned(),
                    organization_name: field_text(organization, "name")
                        .or_else(|| field_text(organization, "organizationName"))
                        .map(str::to_owned),
                    project_id: project_id.to_owned(),
                    project_name: field_text(project, "name")
                        .or_else(|| field_text(project, "projectName"))
                        .map(str::to_owned),
                    product_id: field_text(project, "productId")
                        .or_else(|| field_text(project, "product_id"))
                        .map(str::to_owned),
                });
            }
        }
        if candidates.is_empty() {
            return Err(AuthError::Shape {
                operation: "team candidates",
            });
        }
        Ok(candidates)
    }

    async fn http(
        &self,
        operation: &'static str,
        proxy: Option<&ProxySpec>,
    ) -> Result<reqwest::Client, AuthError> {
        let resolver = self
            .overseas
            .as_ref()
            .ok_or(AuthError::Transport { operation })?;
        let identity = proxy.map_or_else(String::new, |spec| spec.identity().to_owned());
        if let Ok(clients) = self.clients.read()
            && let Some(client) = clients.get(&identity)
        {
            return Ok(client.clone());
        }
        if let Some(spec) = proxy {
            crate::upstream::transport::validate_proxy_endpoint(spec, resolver)
                .await
                .map_err(|_| AuthError::Transport { operation })?;
        }
        let builder = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none());
        let builder = crate::upstream::proxy::configure_client_builder(
            builder,
            Arc::clone(resolver),
            CONNECT_TIMEOUT,
            proxy,
        )
        .map_err(|_| AuthError::Transport { operation })?;
        let client = builder
            .build()
            .map_err(|_| AuthError::Transport { operation })?;
        if let Ok(mut clients) = self.clients.write() {
            clients.entry(identity).or_insert_with(|| client.clone());
        }
        Ok(client)
    }

    /// One bounded request: transport failures, 408, 429 and 5xx are retried;
    /// every business status reaches the strict envelope parser unchanged.
    async fn request(&self, request: Request<'_>) -> Result<Vec<u8>, AuthError> {
        let Request {
            operation,
            method,
            url,
            auth,
            body,
            proxy,
        } = request;
        let http = self.http(operation, proxy).await?;
        for attempt in 0..RETRY_ATTEMPTS {
            let mut request = http
                .request(method.clone(), url)
                .header("user-agent", "ZCode/4.1.2")
                .header("accept", "application/json");
            if let Some((header, value)) = auth {
                request = request.header(header, value);
            }
            if let Some(body) = body {
                request = request
                    .header("content-type", "application/json")
                    .json(body);
            }
            let response = request.send().await;
            match response {
                Ok(response) => {
                    let status = response.status();
                    if status.is_success() {
                        let bytes = response
                            .bytes()
                            .await
                            .map_err(|_| AuthError::Transport { operation })?;
                        if bytes.len() > MAX_BODY {
                            return Err(AuthError::Shape { operation });
                        }
                        return Ok(bytes.to_vec());
                    }
                    if retryable_status(status) && attempt + 1 < RETRY_ATTEMPTS {
                        tokio::time::sleep(RETRY_PAUSE).await;
                        continue;
                    }
                    return Err(AuthError::Transport { operation });
                }
                Err(_) => {
                    tracing::warn!(operation, "ZCode login request failed");
                    if attempt + 1 < RETRY_ATTEMPTS {
                        tokio::time::sleep(RETRY_PAUSE).await;
                        continue;
                    }
                    return Err(AuthError::Transport { operation });
                }
            }
        }
        Err(AuthError::Transport { operation })
    }
}

fn retryable_status(status: StatusCode) -> bool {
    status == StatusCode::REQUEST_TIMEOUT
        || status == StatusCode::TOO_MANY_REQUESTS
        || status.is_server_error()
}

/// Strict `code == 0` envelope. Code 3004 is its own variant so a stale flow
/// never looks like a retryable failure. Neither branch echoes vendor text.
fn envelope(bytes: &[u8], operation: &'static str) -> Result<Value, AuthError> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| AuthError::Shape { operation })?;
    let object = value.as_object().ok_or(AuthError::Shape { operation })?;
    let code = object
        .get("code")
        .and_then(Value::as_i64)
        .ok_or(AuthError::Shape { operation })?;
    if code == FLOW_EXPIRED {
        return Err(AuthError::FlowExpired);
    }
    if code != 0 {
        tracing::warn!(operation, code, "ZCode login returned a business error");
        return Err(AuthError::Envelope { operation, code });
    }
    object
        .get("data")
        .cloned()
        .ok_or(AuthError::Shape { operation })
}

fn ready_login(data: &Value, provider: LoginProvider) -> Result<ReadyLogin, AuthError> {
    let zcode_jwt = required_str(data, "token", "poll")?.to_owned();
    let user = user_from(data, "poll")?;
    let provider_token = |name: &str| {
        data.get(name)
            .and_then(|entry| {
                entry
                    .get("access_token")
                    .or_else(|| entry.get("accessToken"))
            })
            .and_then(Value::as_str)
            .filter(|token| !token.is_empty())
    };
    let access_token = match provider {
        LoginProvider::Zai => provider_token("zai"),
        LoginProvider::Bigmodel => provider_token("bigmodel"),
        LoginProvider::ZaiCn => provider_token("zai")
            .or_else(|| provider_token("bigmodel"))
            .or(Some(zcode_jwt.as_str())),
    }
    .ok_or(AuthError::Shape { operation: "poll" })?
    .to_owned();
    let refresh_token = field_text(data, "refresh_token")
        .or_else(|| field_text(data, "refreshToken"))
        .map(str::to_owned);
    let expires_at = field_i64(data, "expires_in")
        .or_else(|| field_i64(data, "expiresIn"))
        .map(|seconds| Timestamp::now() + SignedDuration::from_secs(seconds));
    let linked_bigmodel = linked_bigmodel(data, "poll")?;
    Ok(ReadyLogin {
        zcode_jwt,
        access_token,
        refresh_token,
        expires_at,
        user,
        linked_bigmodel,
    })
}

fn user_from(data: &Value, operation: &'static str) -> Result<ZcodeUser, AuthError> {
    let user = data.get("user").ok_or(AuthError::Shape { operation })?;
    let account_id = field_text(user, "userId")
        .or_else(|| field_text(user, "user_id"))
        .or_else(|| field_text(user, "id"))
        .ok_or(AuthError::Shape { operation })?;
    Ok(ZcodeUser {
        account_id: account_id.to_owned(),
        email: field_text(user, "email").map(str::to_owned),
        display_name: field_text(user, "userName")
            .or_else(|| field_text(user, "nickName"))
            .or_else(|| field_text(user, "name"))
            .map(str::to_owned),
    })
}

/// A paid `zai_cn` login is only dispatchable with a BigModel account bound to
/// the same ZCode user. A link naming another user is rejected, not guessed.
fn linked_bigmodel(
    data: &Value,
    operation: &'static str,
) -> Result<Option<BigModelLink>, AuthError> {
    let account_id = data
        .get("user")
        .and_then(|user| field_text(user, "userId").or_else(|| field_text(user, "user_id")))
        .or_else(|| field_text(data, "userId"))
        .or_else(|| field_text(data, "user_id"));
    let Some(link) = data
        .get("linked_bigmodel")
        .or_else(|| data.get("linkedBigmodel"))
        .or_else(|| data.get("linked").and_then(|entry| entry.get("bigmodel")))
    else {
        return Ok(None);
    };
    let customer_id = field_text(link, "customerId")
        .or_else(|| field_text(link, "customer_id"))
        .ok_or(AuthError::Shape { operation })?;
    let access_token = field_text(link, "accessToken")
        .or_else(|| field_text(link, "access_token"))
        .ok_or(AuthError::Shape { operation })?;
    if let (Some(expected), Some(actual)) = (
        account_id,
        field_text(link, "userId")
            .or_else(|| field_text(link, "user_id"))
            .or_else(|| field_text(link, "id")),
    ) && expected != actual
    {
        return Err(AuthError::LinkMismatch);
    }
    if customer_id.trim().is_empty() || access_token.trim().is_empty() {
        return Err(AuthError::Shape { operation });
    }
    Ok(Some(BigModelLink {
        customer_id: customer_id.to_owned(),
        access_token: access_token.to_owned(),
    }))
}

fn required_str<'a>(
    data: &'a Value,
    key: &str,
    operation: &'static str,
) -> Result<&'a str, AuthError> {
    field_text(data, key)
        .filter(|value| !value.is_empty())
        .ok_or(AuthError::Shape { operation })
}

fn field_text<'a>(data: &'a Value, key: &str) -> Option<&'a str> {
    data.get(key).and_then(Value::as_str)
}

fn field_i64(data: &Value, key: &str) -> Option<i64> {
    data.get(key).and_then(Value::as_i64)
}

fn timestamp_field(
    data: &Value,
    key: &str,
    operation: &'static str,
) -> Result<Timestamp, AuthError> {
    let value = data.get(key).ok_or(AuthError::Shape { operation })?;
    timestamp_value(value, operation)
}

fn timestamp_value(value: &Value, operation: &'static str) -> Result<Timestamp, AuthError> {
    let number = value.as_i64().ok_or(AuthError::Shape { operation })?;
    let seconds = if number.abs() >= 1_000_000_000_000 {
        number / 1000
    } else {
        number
    };
    Timestamp::from_second(seconds).map_err(|_| AuthError::Shape { operation })
}

fn validate_flow_id(flow_id: &str) -> Result<(), AuthError> {
    if (1..=128).contains(&flow_id.len())
        && flow_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Ok(());
    }
    Err(AuthError::Shape {
        operation: "flow id",
    })
}

fn validate_authorize_url(url: &str) -> Result<(), AuthError> {
    // The init service sends the provider's own authorize host: chat.z.ai for
    // Z.ai, zchat.z.ai for the CN channel, bigmodel.cn for BigModel, and
    // zcode.z.ai for the app's own login page. Only HTTPS on these known hosts
    // may receive a browser authorization.
    const ALLOWED: &[&str] = &[
        "https://chat.z.ai/",
        "https://zchat.z.ai/",
        "https://zcode.z.ai/",
        "https://bigmodel.cn/",
        "https://www.bigmodel.cn/",
    ];
    if ALLOWED
        .iter()
        .any(|prefix| url.starts_with(prefix) && url.len() > prefix.len())
    {
        return Ok(());
    }
    Err(AuthError::Shape {
        operation: "authorize_url",
    })
}

fn validate_poll_token(token: &str) -> Result<(), AuthError> {
    if (1..=128).contains(&token.len()) && token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Ok(());
    }
    Err(AuthError::Shape {
        operation: "poll token",
    })
}
