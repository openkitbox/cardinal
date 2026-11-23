//! Google OAuth refresh and user-info wire client for Antigravity.

use std::sync::Arc;
use std::time::Instant;

use jiff::Timestamp;

use super::ClientKind;
use crate::protocol::{Prepared, ProtocolId};
use crate::upstream::transport::Transport;
use crate::upstream::{Dns, ProxySpec};

pub const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const USERINFO_URL: &str = "https://www.googleapis.com/oauth2/v2/userinfo";

const PERSONAL_CLIENT_ID: &str =
    "1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com";
const BUSINESS_CLIENT_ID: &str =
    "884354919052-36trc1jjb3tguiac32ov6cod268c5blh.apps.googleusercontent.com";
// These are installed OAuth clients. Google does not treat their client
// secrets as confidential; both official client families send their pinned
// secret during refresh, so Cardinal keeps the values here and never persists
// them in the credential bundle.
const PERSONAL_CLIENT_SECRET: &str = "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";
const BUSINESS_CLIENT_SECRET: &str = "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";
const REQUEST_TIMEOUT_SECS: u64 = 15;
const MAX_BODY: usize = 256 << 10;

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("Antigravity authentication service could not be reached")]
    Transport,
    #[error("Antigravity authentication service answered HTTP {0}")]
    Status(reqwest::StatusCode),
    #[error("Antigravity authentication service returned an unusable answer")]
    Protocol,
}

#[derive(Clone, PartialEq, Eq)]
pub struct TokenSet {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_at: Timestamp,
}

impl std::fmt::Debug for TokenSet {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TokenSet")
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserInfo {
    pub email: Option<String>,
}

pub struct Client {
    transport: Arc<Transport>,
}

impl Client {
    #[must_use]
    pub fn new(transport: Arc<Transport>) -> Self {
        Self { transport }
    }

    pub async fn refresh(
        &self,
        refresh_token: &str,
        client_kind: ClientKind,
        proxy: Option<&ProxySpec>,
        now: Timestamp,
    ) -> Result<TokenSet, AuthError> {
        let (client_id, client_secret) = client_config(client_kind);
        let body = form_body(&[
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("refresh_token", refresh_token),
            ("grant_type", "refresh_token"),
        ]);
        let prepared = Prepared {
            protocol: ProtocolId::Gemini,
            url: TOKEN_URL.to_owned(),
            content_type: "application/x-www-form-urlencoded",
            body: bytes::Bytes::from(body),
            stream: false,
            headers: Vec::new(),
            cursor: None,
        };
        let response = self
            .transport
            .send_with_headers_with_proxy(
                &prepared,
                Dns::Overseas,
                &[],
                &[],
                proxy,
                Instant::now() + std::time::Duration::from_secs(REQUEST_TIMEOUT_SECS),
            )
            .await
            .map_err(|_| AuthError::Transport)?;
        let status = response.status();
        let body = self
            .transport
            .read_body(
                response,
                MAX_BODY,
                Instant::now() + std::time::Duration::from_secs(REQUEST_TIMEOUT_SECS),
            )
            .await
            .map_err(|_| AuthError::Transport)?;
        if !status.is_success() {
            return Err(AuthError::Status(status));
        }
        parse_token_response(&body, refresh_token, now)
    }

    pub async fn user_info(
        &self,
        access_token: &str,
        proxy: Option<&ProxySpec>,
    ) -> Result<UserInfo, AuthError> {
        let response = self
            .transport
            .send_get_with_headers_with_proxy(
                USERINFO_URL,
                Dns::Overseas,
                &[("authorization", format!("Bearer {access_token}"))],
                &[],
                proxy,
                Instant::now() + std::time::Duration::from_secs(REQUEST_TIMEOUT_SECS),
            )
            .await
            .map_err(|_| AuthError::Transport)?;
        let status = response.status();
        let body = self
            .transport
            .read_body(
                response,
                MAX_BODY,
                Instant::now() + std::time::Duration::from_secs(REQUEST_TIMEOUT_SECS),
            )
            .await
            .map_err(|_| AuthError::Transport)?;
        if !status.is_success() {
            return Err(AuthError::Status(status));
        }
        let value: serde_json::Value =
            serde_json::from_slice(&body).map_err(|_| AuthError::Protocol)?;
        Ok(UserInfo {
            email: value
                .get("email")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
        })
    }
}

fn client_config(kind: ClientKind) -> (&'static str, &'static str) {
    match kind {
        ClientKind::Personal => (PERSONAL_CLIENT_ID, PERSONAL_CLIENT_SECRET),
        ClientKind::Business => (BUSINESS_CLIENT_ID, BUSINESS_CLIENT_SECRET),
    }
}

fn form_body(fields: &[(&str, &str)]) -> String {
    let mut url = reqwest::Url::parse("https://form.invalid/").expect("constant URL parses");
    url.query_pairs_mut().extend_pairs(fields);
    url.query().unwrap_or_default().to_owned()
}

fn parse_token_response(
    body: &[u8],
    fallback_refresh: &str,
    now: Timestamp,
) -> Result<TokenSet, AuthError> {
    #[derive(serde::Deserialize)]
    struct Response {
        access_token: Option<String>,
        refresh_token: Option<String>,
        expires_in: Option<i64>,
    }
    let response: Response = serde_json::from_slice(body).map_err(|_| AuthError::Protocol)?;
    let access_token = response
        .access_token
        .filter(|value| !value.trim().is_empty())
        .ok_or(AuthError::Protocol)?;
    let expires_in = response
        .expires_in
        .filter(|seconds| *seconds > 0)
        .ok_or(AuthError::Protocol)?;
    let expires_at = now
        .checked_add(jiff::SignedDuration::from_secs(expires_in))
        .map_err(|_| AuthError::Protocol)?;
    Ok(TokenSet {
        access_token,
        refresh_token: response
            .refresh_token
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| fallback_refresh.to_owned()),
        expires_at,
    })
}
