//! The OAuth account's Google Cloud Code control plane.
//!
//! This module owns only control-plane reads: project/tier discovery, the
//! model catalogue and quota summary. It is shared by admin probing and the
//! request-plane wiring; request envelope/stream framing belongs to the wire
//! module. Every request uses the shared transport, the account's explicit
//! proxy, and a bounded response. No OAuth token is persisted here.

use std::sync::Arc;

use jiff::Timestamp;
use serde::Deserialize;
use serde_json::json;
use std::time::Instant;

use crate::upstream::Dns;
use crate::upstream::ProxySpec;
use crate::upstream::transport::Transport;

const DAILY: &str = "https://daily-cloudcode-pa.googleapis.com/v1internal";
const SANDBOX: &str = "https://daily-cloudcode-pa.sandbox.googleapis.com/v1internal";
const PRODUCTION: &str = "https://cloudcode-pa.googleapis.com/v1internal";
const PROJECT_ENDPOINTS: [&str; 3] = [DAILY, SANDBOX, PRODUCTION];
const MODEL_ENDPOINTS: [&str; 3] = [DAILY, SANDBOX, PRODUCTION];
const QUOTA_ENDPOINTS: [&str; 3] = [DAILY, SANDBOX, PRODUCTION];
const MAX_BODY: usize = 8 << 20;
const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Project and plan discovered from `loadCodeAssist`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Project {
    pub id: Option<String>,
    pub tier: Option<String>,
}

/// One model catalogue entry returned by Cloud Code.
#[derive(Debug, Clone, PartialEq)]
pub struct Model {
    pub id: String,
    pub context: Option<u64>,
    pub max_output: Option<u64>,
    pub supports_images: Option<bool>,
    pub quota_remaining: Option<f64>,
    pub quota_reset: Option<Timestamp>,
}

/// One grouped quota bucket returned by `retrieveUserQuotaSummary`.
#[derive(Debug, Clone, PartialEq)]
pub struct QuotaBucket {
    pub group: String,
    pub display_name: String,
    pub description: Option<String>,
    pub bucket_id: Option<String>,
    pub window: Option<String>,
    pub remaining_fraction: Option<f64>,
    pub reset_time: Option<Timestamp>,
}

/// Small transport-only Cloud Code client; all parsing is kept here.
#[derive(Clone)]
pub struct CloudCode {
    transport: Arc<Transport>,
}

impl CloudCode {
    #[must_use]
    pub fn new(transport: Arc<Transport>) -> Self {
        Self { transport }
    }

    pub async fn load_code_assist(
        &self,
        bearer: &str,
        dns: Dns,
        proxy: Option<&ProxySpec>,
    ) -> anyhow::Result<Project> {
        let body = self
            .post_first(
                &PROJECT_ENDPOINTS,
                "loadCodeAssist",
                bearer,
                &json!({"metadata": {"ideType": "ANTIGRAVITY"}}),
                dns,
                proxy,
            )
            .await?;
        parse_project(&body)
    }

    pub async fn fetch_available_models(
        &self,
        bearer: &str,
        project: &str,
        dns: Dns,
        proxy: Option<&ProxySpec>,
    ) -> anyhow::Result<Vec<Model>> {
        let body = self
            .post_first(
                &MODEL_ENDPOINTS,
                "fetchAvailableModels",
                bearer,
                &json!({"project": project}),
                dns,
                proxy,
            )
            .await?;
        parse_models(&body)
    }

    pub async fn retrieve_user_quota_summary(
        &self,
        bearer: &str,
        project: &str,
        dns: Dns,
        proxy: Option<&ProxySpec>,
    ) -> anyhow::Result<Vec<QuotaBucket>> {
        let body = self
            .post_first(
                &QUOTA_ENDPOINTS,
                "retrieveUserQuotaSummary",
                bearer,
                &json!({"project": project}),
                dns,
                proxy,
            )
            .await?;
        parse_quota_summary(&body)
    }

    async fn post_first(
        &self,
        endpoints: &[&str],
        method: &str,
        bearer: &str,
        payload: &serde_json::Value,
        dns: Dns,
        proxy: Option<&ProxySpec>,
    ) -> anyhow::Result<Vec<u8>> {
        let mut last_error = None;
        for endpoint in endpoints {
            let url = format!("{endpoint}:{method}");
            match self.post(&url, bearer, payload, dns, proxy).await {
                Ok(body) => return Ok(body),
                Err(error) => {
                    tracing::warn!(%url, error = %format!("{error:#}"), "Cloud Code control-plane endpoint failed");
                    last_error = Some(error);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("Cloud Code has no configured endpoint")))
    }

    async fn post(
        &self,
        url: &str,
        bearer: &str,
        payload: &serde_json::Value,
        dns: Dns,
        proxy: Option<&ProxySpec>,
    ) -> anyhow::Result<Vec<u8>> {
        let body = serde_json::to_vec(payload)?;
        let prepared = crate::protocol::Prepared {
            protocol: crate::protocol::ProtocolId::Gemini,
            url: url.to_owned(),
            content_type: "application/json",
            body: bytes::Bytes::from(body),
            stream: false,
            headers: Vec::new(),
            cursor: None,
        };
        let headers = [
            ("authorization", format!("Bearer {bearer}")),
            (
                "x-goog-user-project",
                payload
                    .get("project")
                    .and_then(|value| value.as_str())
                    .unwrap_or_default()
                    .to_owned(),
            ),
            ("user-agent", "antigravity/1.15.8 linux/amd64".to_owned()),
            ("client-metadata", "ideType=ANTIGRAVITY".to_owned()),
        ];
        let deadline = Instant::now() + REQUEST_TIMEOUT;
        let response = self
            .transport
            .send_with_headers_with_proxy(&prepared, dns, &headers, &[], proxy, deadline)
            .await?;
        let status = response.status();
        let bytes = self
            .transport
            .read_body(response, MAX_BODY, deadline)
            .await?;
        anyhow::ensure!(status.is_success(), "Cloud Code returned {status}");
        Ok(bytes)
    }
}

fn parse_project(body: &[u8]) -> anyhow::Result<Project> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Response {
        cloudaicompanion_project: Option<String>,
        current_tier: Option<Tier>,
        paid_tier: Option<Tier>,
    }
    #[derive(Deserialize)]
    struct Tier {
        id: Option<String>,
        name: Option<String>,
    }
    let response: Response = serde_json::from_slice(body)?;
    let Response {
        cloudaicompanion_project,
        current_tier,
        paid_tier,
    } = response;
    let tier = paid_tier
        .as_ref()
        .or(current_tier.as_ref())
        .and_then(|tier| tier.name.clone().or_else(|| tier.id.clone()))
        .or_else(|| paid_tier.and_then(|tier| tier.id))
        .or_else(|| current_tier.and_then(|tier| tier.id))
        .filter(|value| !value.trim().is_empty());
    Ok(Project {
        id: cloudaicompanion_project.filter(|value| !value.trim().is_empty()),
        tier,
    })
}

fn parse_models(body: &[u8]) -> anyhow::Result<Vec<Model>> {
    #[derive(Deserialize)]
    struct Response {
        #[serde(default)]
        models: std::collections::BTreeMap<String, Entry>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Entry {
        max_tokens: Option<u64>,
        max_output_tokens: Option<u64>,
        supports_images: Option<bool>,
        #[serde(rename = "supportedGenerationMethods")]
        supported_generation_methods: Option<Vec<String>>,
        disabled: Option<bool>,
        quota_info: Option<QuotaInfo>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct QuotaInfo {
        remaining_fraction: Option<f64>,
        reset_time: Option<String>,
    }
    let response: Response = serde_json::from_slice(body)?;
    Ok(response
        .models
        .into_iter()
        .filter(|(id, entry)| {
            !hidden_model(id)
                && !entry.disabled.unwrap_or(false)
                && entry
                    .supported_generation_methods
                    .as_ref()
                    .is_some_and(|methods| methods.iter().any(|method| method == "generateContent"))
        })
        .map(|(id, entry)| {
            let quota = entry.quota_info;
            Model {
                id,
                context: entry.max_tokens,
                max_output: entry.max_output_tokens,
                supports_images: entry.supports_images,
                quota_remaining: quota.as_ref().and_then(|q| q.remaining_fraction),
                quota_reset: quota.and_then(|q| parse_timestamp(q.reset_time.as_deref())),
            }
        })
        .collect())
}

fn hidden_model(id: &str) -> bool {
    matches!(
        id,
        "chat_20706"
            | "tab_focus"
            | "chat_23310"
            | "chat_44502"
            | "chat_51207"
            | "gemini-2.5-flash-image-preview"
            | "imagen-4"
            | "veo-2"
            | "veo-3"
            | "veo-3.1"
            | "rev19-uic3-1p"
            | "gemini-2.5-flash-thinking"
            | "gemini-2.5-flash-lite"
    ) || id.starts_with("chat_")
        || id.starts_with("tab_")
}

fn parse_quota_summary(body: &[u8]) -> anyhow::Result<Vec<QuotaBucket>> {
    #[derive(Deserialize)]
    struct Response {
        #[serde(default)]
        groups: Vec<Group>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Group {
        display_name: Option<String>,
        description: Option<String>,
        #[serde(default)]
        buckets: Vec<Bucket>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Bucket {
        bucket_id: Option<String>,
        window: Option<String>,
        remaining_fraction: Option<f64>,
        reset_time: Option<String>,
        display_name: Option<String>,
        description: Option<String>,
    }
    let response: Response = serde_json::from_slice(body)?;
    let mut output = Vec::new();
    for group in response.groups {
        let group_name = group
            .display_name
            .unwrap_or_else(|| "Cloud Code".to_owned());
        for bucket in group.buckets {
            output.push(QuotaBucket {
                group: group_name.clone(),
                display_name: bucket.display_name.unwrap_or_else(|| group_name.clone()),
                description: bucket.description.or_else(|| group.description.clone()),
                bucket_id: bucket.bucket_id,
                window: bucket.window,
                remaining_fraction: bucket.remaining_fraction,
                reset_time: parse_timestamp(bucket.reset_time.as_deref()),
            });
        }
    }
    Ok(output)
}

fn parse_timestamp(value: Option<&str>) -> Option<Timestamp> {
    value.and_then(|value| value.parse().ok())
}
