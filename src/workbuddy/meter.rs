//! WorkBuddy's billing meter wire: where it is called and what it carries.
//!
//! Account quota probes and the relay's auth recovery both need the same
//! second opinion. Keeping the origin choice, headers and POST in one place
//! prevents the two callers from drifting onto different hosts or header sets.

use std::time::Duration;

use bytes::Bytes;

use crate::capabilities::Build;
use crate::capabilities::WorkbuddyCredential;
use crate::capabilities::workbuddy::validate_credential_host;
use crate::capabilities::workbuddy_headers;
use crate::protocol::Prepared;
use crate::protocol::ProtocolId;
use crate::upstream::Dns;
use crate::upstream::ProxySpec;
use crate::upstream::transport::Transport;
use crate::upstream::transport::TransportError;

use super::WorkbuddyOAuth;

/// The meter's answer before any caller interprets the envelope.
pub(crate) struct MeterReply {
    pub(crate) status: u16,
    pub(crate) body: Vec<u8>,
}

/// One account's meter request, with the vendor-owned origin and headers.
pub(crate) struct MeterRequest<'a> {
    transport: &'a Transport,
    dns: Dns,
    proxy: Option<&'a ProxySpec>,
    base: String,
    headers: Vec<(&'static str, String)>,
}

impl<'a> MeterRequest<'a> {
    /// Build the meter request for one account, or `None` when the bundle's
    /// domain is not a credential host for this build.
    pub(crate) fn new(
        transport: &'a Transport,
        dns: Dns,
        proxy: Option<&'a ProxySpec>,
        bundle: &WorkbuddyOAuth,
        build: Build,
    ) -> Option<Self> {
        let base = origin(build, bundle.domain.as_deref())?;
        let mut headers = workbuddy_headers(
            build,
            WorkbuddyCredential::Account {
                access_token: &bundle.access_token,
                uid: &bundle.uid,
                domain: bundle.domain.as_deref(),
            },
            None,
        );
        if let Some(enterprise_id) = bundle
            .enterprise_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
        {
            headers.push(("x-enterprise-id", enterprise_id.to_owned()));
            headers.push(("x-tenant-id", enterprise_id.to_owned()));
        }
        Some(Self {
            transport,
            dns,
            proxy,
            base,
            headers,
        })
    }

    /// One POST to a meter path. The body is returned untouched; callers own
    /// envelope and status policy. Logging is the caller's, so no token or
    /// vendor body can leak from here.
    pub(crate) async fn post(
        &self,
        path: &str,
        body: &serde_json::Value,
        timeout: Duration,
        max_body: usize,
    ) -> Result<MeterReply, TransportError> {
        let prepared = Prepared {
            protocol: ProtocolId::OpenAiChat,
            url: format!("{}{path}", self.base),
            content_type: "application/json",
            body: Bytes::from(body.to_string()),
            stream: false,
            headers: Vec::new(),
            cursor: None,
        };
        let deadline = std::time::Instant::now() + timeout;
        let response = self
            .transport
            .send_with_headers_with_proxy(
                &prepared,
                self.dns,
                &self.headers,
                &[],
                self.proxy,
                deadline,
            )
            .await?;
        let status = response.status().as_u16();
        let body = self
            .transport
            .read_body(response, max_body, deadline)
            .await?;
        Ok(MeterReply { status, body })
    }
}

/// The account's meter origin: its cloud-hosted enterprise host when it has
/// one, otherwise the build's API root. Personal accounts report a console
/// host as their domain, which does not serve the meter path.
fn origin(build: Build, domain: Option<&str>) -> Option<String> {
    let Some(domain) = domain else {
        return Some(build.endpoint().to_owned());
    };
    if !validate_credential_host(build, domain) {
        return None;
    }
    let host = reqwest::Url::parse(domain)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .or_else(|| {
            reqwest::Url::parse(&format!("https://{}", domain.trim()))
                .ok()
                .and_then(|url| url.host_str().map(str::to_owned))
        })?;
    if cloud_hosted(&host) {
        Some(format!("https://{host}"))
    } else {
        Some(build.endpoint().to_owned())
    }
}

fn cloud_hosted(host: &str) -> bool {
    // WorkBuddy's product config marks these enterprise-owned hosts with
    // `cloudHostedDomain`; personal console hosts stay on the API origin.
    let host = host.to_ascii_lowercase();
    // Tencent's own iOA host matches the cloud pattern but is served by the
    // API root, as WorkBuddy's desktop client checks iOA first.
    if host == "tencent.sso.copilot.tencent.com" || host == "tencent.sso.codebuddy.cn" {
        return false;
    }
    [
        ".sso.copilot.tencent.com",
        ".copilot.qq.com",
        ".sso.codebuddy.cn",
    ]
    .into_iter()
    .any(|suffix| {
        host.strip_suffix(suffix).is_some_and(|prefix| {
            !prefix.is_empty()
                && !prefix.contains('.')
                && prefix
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
    })
}
