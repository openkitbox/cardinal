//! Upstream model-list probing (admin plane): a provider's `/models` list
//! doubles as the key validation for the add-key flow — the fetch proving
//! "this key authenticates and the endpoint answers" also returns the model
//! ids the route editor offers for picking. Nothing here is on the relay hot
//! path; requests are plain GETs with a per-attempt timeout and a bounded
//! body read.
//!
//! Kiro is the one vendor whose catalogue is neither a `/models` GET nor keyed
//! by an API key: [`fetch_kiro_models`] POSTs the control plane
//! (`KiroControlPlaneBearerService.ListAvailableModels`) with the OIDC bearer
//! and parses the AWS JSON answer.

use anyhow::Context as _;

use crate::relay::capabilities::{Build, WorkbuddyCredential, workbuddy_headers};
use crate::upstream::ProxySpec;
use crate::upstream::codex_version::CodexClientVersion;

/// One probe attempt's budget (matches the magnitude the relay allows for
/// opening a response).
const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);
/// A model list is a few hundred small objects; 8 MiB caps abuse/misconfig.
const MAX_BODY: usize = 8 << 20;
/// How much of a regular probe error body's text is quoted in diagnostics.
const ERROR_SNIPPET: usize = 200;
/// One model a key can list at its provider, with the attributes the list
/// carries. Most vendor endpoints return ids only; the optional fields are
/// populated when the wire says so. Two attribute namings are read:
/// OpenRouter-flavoured (`context_length`, `modalities.input`) and
/// DeepSeek/Kimi-flavoured (`context_window`, flat `input_modalities`, and the
/// effort block in any of its published shapes — see the model-list parser).
///
/// The struct is also the wire shape of a key's persisted model-list snapshot
/// (`gateway_provider_keys.models`), so it round-trips through serde; the
/// defaults keep older/partial payloads decodable.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ProbeModel {
    pub id: String,
    /// Kiro's model pricing multiplier. Other providers leave this absent.
    #[serde(default, deserialize_with = "deserialize_rate_multiplier")]
    pub rate_multiplier: Option<f64>,
    /// Context window in tokens (`context_length` or `context_window`).
    #[serde(default)]
    pub context: Option<u64>,
    /// Longest reply in tokens (`max_output_tokens`).
    #[serde(default)]
    pub max_output: Option<u64>,
    /// Non-text input modalities, coarsened to the media family (`image`,
    /// `audio`, `video`, `pdf`, …). Vendors name them inconsistently — Kiro
    /// says `IMAGE`, OpenCode lists MIME types (`image/jpeg`) — so the parsed
    /// kind, not the wire token, is what a snapshot stores and a UI shows.
    #[serde(default)]
    pub input_modalities: Vec<String>,
    /// Reasoning effort levels the list says the model takes.
    #[serde(default)]
    pub effort_levels: Vec<String>,
    /// The vendor's default reasoning level, canonical; `None` when the list
    /// does not name one. Dispatch falls back to it when a client sends a
    /// level outside the closed vocabulary.
    #[serde(default)]
    pub default_effort: Option<String>,
    /// Service tiers the vendor says the model supports. Only Codex's catalogue
    /// currently supplies this; older snapshots decode to an empty list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub service_tiers: Vec<String>,
}

/// Read a vendor rate multiplier tolerantly. The field is optional metadata, so
/// a malformed, non-positive, or non-finite value degrades to `None` instead of
/// rejecting the whole model list or a persisted snapshot that carries it.
fn deserialize_rate_multiplier<'de, D>(deserializer: D) -> Result<Option<f64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = <Option<serde_json::Value> as serde::Deserialize>::deserialize(deserializer)?;
    Ok(value
        .as_ref()
        .and_then(serde_json::Value::as_f64)
        .filter(|value| value.is_finite() && *value > 0.0))
}

/// Fetch the models a key can list at a provider endpoint.
///
/// Candidate URLs follow the relay's addressing shape: a versioned base
/// (…/v1, …/paas/v4) is asked only at `{base}/models`; a bare host is asked
/// at `{base}/models` then `{base}/v1/models`. `anthropic_messages` goes to
/// `{base}/v1/models` with the version header. Every candidate is tried in
/// order; the error aggregates all attempts so a misconfigured base_url
/// shows everything that was asked.
///
/// `org_id` is the OpenCode workspace an organization-scoped account bearer is
/// bound to; it rides as `x-opencode-org-id` and every other caller passes
/// `None` (the header is meaningless there). Without it the gateway answers the
/// organization's default scope, so the catalogue probe would cache the wrong
/// account's models.
/// Credentials for a model-list probe. The optional org id only affects
/// OpenCode upstreams (`x-opencode-org-id`); bundling it with the key keeps
/// [`fetch_models`] under clippy's argument ceiling.
pub struct ProbeCredentials<'a> {
    pub api_key: &'a str,
    pub org_id: Option<&'a str>,
}

pub async fn fetch_models(
    base_url: &str,
    protocol: &str,
    auth_scheme: &str,
    credentials: &ProbeCredentials<'_>,
    transport: &crate::upstream::transport::Transport,
    dns: crate::upstream::Dns,
    proxy: Option<&ProxySpec>,
) -> anyhow::Result<Vec<ProbeModel>> {
    let urls = model_list_urls(base_url, protocol)?;
    let resolver = transport.resolver(dns);
    if let Some(spec) = proxy {
        crate::upstream::transport::validate_proxy_endpoint(spec, resolver).await?;
    }
    let builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
    let builder = crate::upstream::proxy::configure_client_builder(
        builder,
        std::sync::Arc::clone(resolver),
        PROBE_TIMEOUT,
        proxy,
    )?;
    let client = builder.build()?;
    let mut errors = Vec::new();
    for url in &urls {
        match fetch_at(
            &client,
            url,
            protocol,
            auth_scheme,
            credentials.api_key,
            credentials.org_id,
        )
        .await
        {
            Ok(models) if !models.is_empty() => return Ok(models),
            Ok(_) => errors.push(format!("{url}: no models listed")),
            Err(error) => errors.push(format!("{error:#}")),
        }
    }
    anyhow::bail!("拉取模型列表失败：{}", errors.join("；"))
}

/// The candidate model-list URLs for an endpoint, in try order.
fn model_list_urls(base_url: &str, protocol: &str) -> anyhow::Result<Vec<String>> {
    let base = base_url.trim().trim_end_matches('/');
    anyhow::ensure!(!base.is_empty(), "base_url 不能为空");
    let mut urls = vec![format!("{base}/models")];
    match protocol {
        "anthropic_messages" => urls = vec![format!("{base}/v1/models")],
        // Gemini's base is the version root (`…/v1beta`): the native list is
        // `{base}/models`, paginated (pageSize/pageToken) by the fetcher.
        "gemini" => {}
        // A bare host may carry its API one version segment down (kimi's
        // https://api.moonshot.cn lists at /v1/models); a versioned base names
        // the API as it is and is asked only as written. The Coding Plan
        // variants fit this rule unchanged: kimi-code's base IS the version root
        // (`…/coding/v1`), so the probe hits `{base}/models` = `/coding/v1/models`
        // — a route the service answers.
        //
        // Retrieval providers share the rule exactly: the model list lives
        // beside the embedding endpoint (`…/v1/models` for `…/v1/embeddings`),
        // so a bare host gets the same version-segment probe and a versioned
        // base is asked as written.
        "openai_chat" | "openai_embeddings" if !versioned(base) => {
            urls.push(format!("{base}/v1/models"));
        }
        "openai_chat" | "openai_embeddings" => {}
        other => anyhow::bail!("协议 {other} 没有模型列表端点"),
    }
    Ok(urls)
}

/// Whether an API base URL carries a version path segment (v1, v4, v1beta…).
fn versioned(base: &str) -> bool {
    let rest = base
        .split_once("://")
        .map(|(_, after)| after)
        .unwrap_or(base);
    let path = rest.split_once('/').map(|(_, path)| path).unwrap_or("");
    let path = path.split(['?', '#']).next().unwrap_or("");
    path.split('/').any(|seg| {
        seg.len() >= 2
            && seg.as_bytes()[0].eq_ignore_ascii_case(&b'v')
            && seg.as_bytes()[1].is_ascii_digit()
    })
}

async fn fetch_at(
    client: &reqwest::Client,
    url: &str,
    protocol: &str,
    auth_scheme: &str,
    api_key: &str,
    org_id: Option<&str>,
) -> anyhow::Result<Vec<ProbeModel>> {
    let mut request = client
        .get(url)
        .timeout(PROBE_TIMEOUT)
        .header(reqwest::header::ACCEPT, "application/json");
    request = match auth_scheme {
        "bearer" => request.bearer_auth(api_key),
        "x_api_key" => request.header("x-api-key", api_key),
        "x_goog_api_key" => request.header("x-goog-api-key", api_key),
        "query" => request.query(&[("key", api_key)]),
        other => anyhow::bail!("auth scheme {other} 不支持探测"),
    };
    request = match org_id {
        Some(org_id) => request.header("x-opencode-org-id", org_id),
        None => request,
    };
    if protocol == "anthropic_messages" {
        request = request.header("anthropic-version", "2023-06-01");
    }
    if protocol == "gemini" {
        // Google's list pages: ask generously, follow nextPageToken (the walk
        // is capped at 20 pages — a buggy endpoint's self-link must not loop).
        let mut models = Vec::new();
        let mut page_token: Option<String> = None;
        for _ in 0..20 {
            let mut page_request = request
                .try_clone()
                .context("probe request is not cloneable")?
                .query(&[("pageSize", "1000")]);
            if let Some(token) = &page_token {
                page_request = page_request.query(&[("pageToken", token.as_str())]);
            }
            let response = page_request.send().await.context(url.to_string())?;
            let status = response.status();
            let body = read_bounded(response).await.context(url.to_string())?;
            if !status.is_success() {
                let snippet: String = body.chars().take(ERROR_SNIPPET).collect();
                anyhow::bail!("{url}: {status} {snippet}");
            }
            // The page's models go through the merged parser; only the pagination
            // token is Gemini-specific.
            #[derive(serde::Deserialize)]
            struct Page {
                #[serde(rename = "nextPageToken")]
                next: Option<String>,
            }
            let mut page =
                parse_models(&body).with_context(|| format!("{url}: 响应不是模型列表"))?;
            let next = serde_json::from_str::<Page>(&body)
                .ok()
                .and_then(|page| page.next);
            models.append(&mut page);
            match next {
                Some(token) if !token.is_empty() => page_token = Some(token),
                _ => return Ok(models),
            }
        }
        return Ok(models);
    }
    let response = request.send().await.context(url.to_string())?;
    let status = response.status();
    let body = read_bounded(response).await.context(url.to_string())?;
    if !status.is_success() {
        let snippet: String = body.chars().take(ERROR_SNIPPET).collect();
        anyhow::bail!("{url}: {status} {snippet}");
    }
    parse_models(&body).context(format!("{url}: 响应不是模型列表"))
}

/// Read a response body with a hard byte cap (the model list is small; a
/// runaway or hostile endpoint must not fill memory).
async fn read_bounded(response: reqwest::Response) -> anyhow::Result<String> {
    use futures::StreamExt as _;
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        body.extend_from_slice(&chunk?);
        anyhow::ensure!(body.len() <= MAX_BODY, "模型列表超过 {MAX_BODY} 字节上限");
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// Coarsen one vendor modality token to its media family.
///
/// Callers act on "can this model take an image?", never on the concrete MIME
/// type, and the list shapes differ: Kiro publishes `IMAGE`, OpenCode publishes
/// MIME types (`image/jpeg`, `application/pdf`), OpenRouter publishes families
/// already. Keeping the wire token verbatim made every UI chip that lists a
/// model's inputs dozens of words long, so the family is the stored unit. An
/// unknown family is kept as-is rather than dropped — silently hiding a
/// capability is worse than an unexpected label.
fn coarse_modality(value: &str) -> Option<String> {
    let value = value.trim().to_ascii_lowercase();
    if value.is_empty() || value == "text" {
        return None;
    }
    let family = value
        .split_once('/')
        .map_or(value.as_str(), |(family, _)| family);
    let coarse = match family {
        "image" | "audio" | "video" => family.to_owned(),
        // Documents arrive as `application/pdf`; the family alone ("application")
        // says nothing, so the subtype is the honest unit here.
        "application" => value
            .split_once('/')
            .map_or_else(|| family.to_owned(), |(_, subtype)| subtype.to_owned()),
        _ => family.to_owned(),
    };
    Some(coarse)
}

/// Normalize a vendor modality list: text dropped, families coarsened, first
/// occurrence wins (duplicates across MIME types collapse to one badge).
fn normalize_modalities(values: Vec<String>) -> Vec<String> {
    let mut normalized: Vec<String> = Vec::with_capacity(values.len());
    for value in values {
        let Some(coarse) = coarse_modality(&value) else {
            continue;
        };
        if !normalized.contains(&coarse) {
            normalized.push(coarse);
        }
    }
    normalized
}

/// Parse both wire shapes a model list comes in: OpenAI's `{"data": [...]}`
/// and the `{"models": [...]}` flavour (Gemini/Anthropic); the id is `id` or
/// `name` (a Gemini `models/<id>` name is stripped to the id). Blank ids are
/// skipped, and a Gemini entry whose `supportedGenerationMethods` exists but
/// lacks `generateContent` (embedding/Imagen/Veo models) is skipped; optional
/// attributes (context window, output cap, extra input modalities, effort
/// levels) are kept when the list carries them, under either naming (see
/// [`ProbeModel`]). Display names (`name`/`display_name`/`label`) are ignored
/// — callers show the id only.
fn parse_models(body: &str) -> anyhow::Result<Vec<ProbeModel>> {
    #[derive(serde::Deserialize)]
    struct List {
        #[serde(default)]
        data: Vec<Entry>,
        #[serde(default)]
        models: Vec<Entry>,
    }
    #[derive(serde::Deserialize)]
    struct Entry {
        id: Option<String>,
        /// Gemini's id when `id` is absent (a DeepSeek-style display name in
        /// `name` is ignored — callers show ids only).
        name: Option<String>,
        kind: Option<String>,
        modalities: Option<Modalities>,
        input_modalities: Option<Vec<String>>,
        /// OpenRouter naming; some lists hand it over as a string.
        context_length: Option<serde_json::Value>,
        /// DeepSeek naming.
        context_window: Option<serde_json::Value>,
        max_output_tokens: Option<serde_json::Value>,
        /// Gemini naming (`inputTokenLimit` / `outputTokenLimit`).
        #[serde(rename = "inputTokenLimit")]
        input_token_limit: Option<serde_json::Value>,
        #[serde(rename = "outputTokenLimit")]
        output_token_limit: Option<serde_json::Value>,
        /// Gemini: the methods the model serves. When the list carries it, a
        /// model without generateContent (embedding, Imagen, Veo) is skipped —
        /// no agent can talk to it.
        #[serde(rename = "supportedGenerationMethods")]
        supported_generation_methods: Option<Vec<String>>,
        /// DeepSeek: `effort.supported_levels` + `default_level`.
        effort: Option<EffortBlock>,
        /// Kimi: `think_efforts.valid_efforts` + `default_effort`.
        think_efforts: Option<EffortBlock>,
        /// Kimi's alternate spelling: `reasoning.effort.valid` + `default`.
        reasoning: Option<Reasoning>,
    }
    #[derive(serde::Deserialize)]
    struct Modalities {
        input: Vec<String>,
    }
    #[derive(serde::Deserialize)]
    struct EffortBlock {
        #[serde(default)]
        supported_levels: Vec<String>,
        #[serde(default)]
        valid_efforts: Vec<String>,
        #[serde(default)]
        valid: Vec<String>,
        #[serde(default)]
        default_level: Option<String>,
        #[serde(default)]
        default_effort: Option<String>,
        #[serde(default)]
        default: Option<String>,
    }
    #[derive(serde::Deserialize)]
    struct Reasoning {
        effort: Option<EffortBlock>,
    }
    fn token_count(value: serde_json::Value) -> Option<u64> {
        match value {
            serde_json::Value::Number(number) => {
                number.as_f64().filter(|n| *n > 0.0).map(|n| n as u64)
            }
            serde_json::Value::String(text) => text.trim().parse::<u64>().ok().filter(|n| *n > 0),
            _ => None,
        }
    }
    let list: List = serde_json::from_str(body)?;
    let models = list
        .data
        .into_iter()
        .chain(list.models)
        .filter_map(|entry| {
            // Gemini's list also carries embedding/Imagen/Veo models; a method list
            // that lacks generateContent means no agent can talk to it.
            if entry
                .supported_generation_methods
                .as_ref()
                .is_some_and(|methods| !methods.iter().any(|method| method == "generateContent"))
            {
                return None;
            }
            let id = entry.id.or(entry.name)?;
            let id = id
                .trim()
                .strip_prefix("models/")
                .unwrap_or(id.trim())
                .to_owned();
            if id.is_empty() {
                return None;
            }
            let context = entry
                .context_length
                .or(entry.context_window)
                .or(entry.input_token_limit)
                .and_then(token_count);
            let max_output = entry
                .max_output_tokens
                .or(entry.output_token_limit)
                .and_then(token_count);
            let mut input_modalities = normalize_modalities(
                entry
                    .modalities
                    .map(|m| m.input)
                    .or(entry.input_modalities)
                    .unwrap_or_default(),
            );
            if entry.kind.as_deref() == Some("image")
                && !input_modalities.iter().any(|input| input == "image")
            {
                input_modalities.push("image".into());
            }
            // Vendors publish the same effort data under different names:
            // DeepSeek `effort.supported_levels`, Kimi `think_efforts.valid_efforts`
            // or `reasoning.effort.valid`. Take the first block that actually
            // lists levels, and its matching default.
            let effort = [
                entry.effort,
                entry.think_efforts,
                entry.reasoning.and_then(|reasoning| reasoning.effort),
            ]
            .into_iter()
            .flatten()
            .find(|block| {
                !block.supported_levels.is_empty()
                    || !block.valid_efforts.is_empty()
                    || !block.valid.is_empty()
            });
            let (effort_levels, default_effort) = match effort {
                Some(effort) => {
                    let levels = if !effort.supported_levels.is_empty() {
                        effort.supported_levels
                    } else if !effort.valid_efforts.is_empty() {
                        effort.valid_efforts
                    } else {
                        effort.valid
                    };
                    let default = effort
                        .default_level
                        .or(effort.default_effort)
                        .or(effort.default);
                    let levels = crate::translation::ir::Effort::canonical_levels(&levels);
                    let default = default
                        .as_deref()
                        .and_then(crate::translation::ir::Effort::parse_name)
                        .filter(|level| !matches!(level, crate::translation::ir::Effort::None))
                        .map(crate::translation::ir::Effort::chat_name)
                        .map(str::to_owned);
                    (levels, default)
                }
                None => (Vec::new(), None),
            };
            Some(ProbeModel {
                id,
                rate_multiplier: None,
                context,
                max_output,
                input_modalities,
                effort_levels,
                default_effort,
                service_tiers: Vec::new(),
            })
        })
        .collect();
    Ok(models)
}

// ---------- Kiro (control-plane model catalogue) ----------

/// Fetch a Kiro key's model catalogue.
///
/// The call lives on the KAS control plane (`management.{api_region}.kiro.dev`)
/// — neither the runtime host the chat path speaks to nor the CodeWhisperer
/// host of the quota probe answers `ListAvailableModels` — and its bearer is
/// the shared token manager's, so this probe and dispatch run over one
/// credential cache and one refresh path. Region and `profileArn` come from
/// that credential, never from the provider row: the region becomes part of
/// the hostname, and the bearer travels with the call.
///
/// Effort/reasoning schemas (`additionalModelRequestFieldsSchema`) are
/// deliberately not mapped into [`ProbeModel::effort_levels`]: the Kiro kernel
/// does not encode effort yet, so advertising levels it cannot honor would
/// over-promise.
pub async fn fetch_kiro_models(
    transport: &crate::upstream::transport::Transport,
    context: &crate::upstream::KiroCallContext,
    dns: crate::upstream::Dns,
    proxy: Option<&ProxySpec>,
) -> anyhow::Result<Vec<ProbeModel>> {
    anyhow::ensure!(
        crate::kiro::valid_region(&context.api_region),
        "Kiro API region {:?} cannot form a control-plane host",
        context.api_region
    );
    let mut body = serde_json::Map::new();
    body.insert(
        "origin".to_owned(),
        serde_json::Value::String("KIRO_CLI".to_owned()),
    );
    if let Some(profile_arn) = &context.profile_arn {
        body.insert(
            "profileArn".to_owned(),
            serde_json::Value::String(profile_arn.clone()),
        );
    }
    let prepared = crate::protocol::Prepared {
        protocol: crate::protocol::ProtocolId::Kiro,
        url: crate::kiro::profile::management_endpoint(&context.api_region),
        content_type: "application/x-amz-json-1.0",
        body: bytes::Bytes::from(serde_json::Value::Object(body).to_string()),
        stream: false,
        headers: crate::kiro::profile::models_static_headers(),
        cursor: None,
    };
    let auth = [("authorization", format!("Bearer {}", context.bearer()))];
    let deadline = std::time::Instant::now() + PROBE_TIMEOUT;
    let response = transport
        .send_with_headers_with_proxy(&prepared, dns, &auth, &[], proxy, deadline)
        .await
        .map_err(|_| anyhow::anyhow!("模型目录服务请求失败"))?;
    let status = response.status();
    let body = transport
        .read_body(response, MAX_BODY, deadline)
        .await
        .map_err(|_| anyhow::anyhow!("模型目录响应不可读"))?;
    if !status.is_success() {
        // The control plane's error body is upstream-controlled and may quote
        // request context; the status plus the fixed message is all that
        // crosses the admin API (and, for a Kiro probe, the only detail the
        // operator's log line can carry).
        anyhow::bail!("模型目录服务拒绝请求 (HTTP {})", status.as_u16());
    }
    parse_kiro_models(&String::from_utf8_lossy(&body))
        .map_err(|_| anyhow::anyhow!("模型目录响应无效"))
}

/// Parse the control plane's `{"models": [...]}` answer into [`ProbeModel`]s.
///
/// `tokenLimits` carries the windows the account actually holds, so a route
/// object derived from this snapshot advertises the real context/output caps;
/// `supportedInputTypes` names the modalities beyond text. `auto` is kept — it
/// is a model the vendor dispatches server-side, not a placeholder.
fn parse_kiro_models(body: &str) -> anyhow::Result<Vec<ProbeModel>> {
    #[derive(serde::Deserialize)]
    struct List {
        #[serde(default)]
        models: Vec<Entry>,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Entry {
        model_id: Option<String>,
        token_limits: Option<TokenLimits>,
        #[serde(default)]
        supported_input_types: Vec<String>,
        #[serde(default, deserialize_with = "deserialize_rate_multiplier")]
        rate_multiplier: Option<f64>,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct TokenLimits {
        max_input_tokens: Option<u64>,
        max_output_tokens: Option<u64>,
    }
    let list: List = serde_json::from_str(body)?;
    anyhow::ensure!(!list.models.is_empty(), "Kiro model catalogue is empty");
    let models: Vec<_> = list
        .models
        .into_iter()
        .filter_map(|entry| {
            let id = entry.model_id?.trim().to_owned();
            if id.is_empty() {
                return None;
            }
            let input_modalities = normalize_modalities(entry.supported_input_types);
            let limits = entry.token_limits;
            Some(ProbeModel {
                id,
                rate_multiplier: entry.rate_multiplier,
                context: limits
                    .as_ref()
                    .and_then(|limits| limits.max_input_tokens)
                    .filter(|tokens| *tokens > 0),
                max_output: limits
                    .as_ref()
                    .and_then(|limits| limits.max_output_tokens)
                    .filter(|tokens| *tokens > 0),
                input_modalities,
                // See the fetch's doc: the vendor's effort schemas are not
                // encoded by the Kiro kernel, so they are not advertised.
                effort_levels: Vec::new(),
                default_effort: None,
                service_tiers: Vec::new(),
            })
        })
        .collect();
    anyhow::ensure!(
        !models.is_empty(),
        "Kiro model catalogue has no usable models"
    );
    Ok(models)
}

/// The models a Cursor account may run, from the agent API's
/// `GetUsableModels` (what `cursor-agent models` shows). The ids are Cursor's
/// own, verbatim — `claude-opus-5-5-high`, `claude-opus-5-5-low-fast`, … —
/// because the Run names the model by exactly that id; the effort and the
/// fast tier are words inside it, not knobs of ours. The bearer is the
/// account's resolved one (login bundle or exchanged API key), so a probe's
/// refresh is a chat's refresh.
///
/// The picker catalogue (`AvailableModels`) and its `@300k`/`@1m` synthesis
/// are not asked for: the usable list is the authority on what a Run may
/// name, and every entry of it runs as listed.
pub async fn fetch_cursor_models(
    transport: &crate::upstream::transport::Transport,
    bearer: &crate::upstream::cursor_tokens::CursorBearer,
    dns: crate::upstream::Dns,
    proxy: Option<&ProxySpec>,
) -> anyhow::Result<Vec<ProbeModel>> {
    use crate::protocol::cursor::request as cursor_request;
    let prepared = cursor_request::unary_json(
        cursor_request::USABLE_MODELS_PATH,
        bytes::Bytes::from_static(b"{}"),
    );
    let headers = cursor_request::unary_headers(bearer.access_token(), bearer.team_id());
    let deadline = std::time::Instant::now() + PROBE_TIMEOUT;
    let response = transport
        .send_with_headers_with_proxy(&prepared, dns, &headers, &[], proxy, deadline)
        .await
        .map_err(|_| anyhow::anyhow!("模型目录服务请求失败"))?;
    let status = response.status();
    let body = transport
        .read_body(response, MAX_BODY, deadline)
        .await
        .map_err(|_| anyhow::anyhow!("模型目录响应不可读"))?;
    if !status.is_success() {
        // The vendor's error body may quote request context; the status plus
        // the fixed message is all that crosses the admin API.
        anyhow::bail!("模型目录服务拒绝请求 (HTTP {})", status.as_u16());
    }
    parse_cursor_models(&String::from_utf8_lossy(&body))
        .map_err(|_| anyhow::anyhow!("模型目录响应无效"))
}

/// Fetch WorkBuddy's account-specific model catalogue.
pub async fn fetch_workbuddy_models(
    base: &str,
    build: Build,
    credential: WorkbuddyCredential<'_>,
    transport: &crate::upstream::transport::Transport,
    dns: crate::upstream::Dns,
    proxy: Option<&ProxySpec>,
) -> anyhow::Result<Vec<ProbeModel>> {
    let base = base.trim_end_matches('/');
    anyhow::ensure!(!base.is_empty(), "WorkBuddy endpoint is empty");
    let url = format!("{base}/v3/config");
    let host = reqwest::Url::parse(base)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .ok_or_else(|| anyhow::anyhow!("WorkBuddy endpoint is invalid"))?;
    anyhow::ensure!(
        crate::relay::capabilities::workbuddy::host_allowed(build, &host),
        "WorkBuddy endpoint host is not allowed"
    );
    let headers = workbuddy_headers(build, credential, None);
    let deadline = std::time::Instant::now() + PROBE_TIMEOUT;
    let response = transport
        .send_get_with_headers_with_proxy(&url, dns, &headers, &[], proxy, deadline)
        .await
        .map_err(|_| anyhow::anyhow!("WorkBuddy model catalogue request failed"))?;
    let status = response.status();
    let body = transport
        .read_body(response, MAX_BODY, deadline)
        .await
        .map_err(|_| anyhow::anyhow!("WorkBuddy model catalogue response unreadable"))?;
    if !status.is_success() {
        anyhow::bail!(
            "WorkBuddy model catalogue rejected request (HTTP {})",
            status.as_u16()
        );
    }
    parse_workbuddy_config(&String::from_utf8_lossy(&body))
}

/// Parse WorkBuddy's `{code, data: {models: [...]}}` response envelope.
pub fn parse_workbuddy_config(body: &str) -> anyhow::Result<Vec<ProbeModel>> {
    #[derive(serde::Deserialize)]
    struct Envelope {
        code: i64,
        data: Option<Data>,
    }
    #[derive(serde::Deserialize)]
    struct Data {
        models: Option<Vec<Entry>>,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Entry {
        id: Option<String>,
        name: Option<String>,
        max_input_tokens: Option<u64>,
        max_output_tokens: Option<u64>,
        #[serde(default)]
        supports_images: bool,
        #[serde(default)]
        supports_reasoning: bool,
        reasoning: Option<WorkbuddyReasoning>,
    }

    let envelope: Envelope = serde_json::from_str(body)?;
    anyhow::ensure!(
        envelope.code == 0,
        "WorkBuddy model catalogue returned an error"
    );
    let entries = envelope
        .data
        .and_then(|data| data.models)
        .ok_or_else(|| anyhow::anyhow!("WorkBuddy model catalogue has invalid models"))?;
    anyhow::ensure!(!entries.is_empty(), "WorkBuddy model catalogue is empty");
    let models: Vec<ProbeModel> = entries
        .into_iter()
        .filter_map(|entry| {
            let id = [entry.id, entry.name]
                .into_iter()
                .flatten()
                .map(|value| value.trim().to_owned())
                .find(|value| !value.is_empty())?;
            let (effort_levels, default_effort) =
                workbuddy_efforts(entry.supports_reasoning, entry.reasoning);
            Some(ProbeModel {
                id,
                rate_multiplier: None,
                context: entry.max_input_tokens.filter(|value| *value > 0),
                max_output: entry.max_output_tokens.filter(|value| *value > 0),
                input_modalities: if entry.supports_images {
                    vec!["image".to_owned()]
                } else {
                    Vec::new()
                },
                effort_levels,
                default_effort,
                service_tiers: Vec::new(),
            })
        })
        .collect();
    anyhow::ensure!(
        !models.is_empty(),
        "WorkBuddy model catalogue has no usable models"
    );
    Ok(models)
}

fn workbuddy_efforts(
    supports_reasoning: bool,
    reasoning: Option<WorkbuddyReasoning>,
) -> (Vec<String>, Option<String>) {
    let supplied = reasoning
        .as_ref()
        .and_then(|reasoning| reasoning.supported_efforts.as_deref())
        .unwrap_or_default();
    let mut levels = if supplied.is_empty() {
        if supports_reasoning {
            ["low", "high", "max"].map(str::to_owned).to_vec()
        } else {
            Vec::new()
        }
    } else {
        crate::translation::ir::Effort::canonical_levels(supplied)
    };
    if supplied.is_empty()
        && supports_reasoning
        && let Some(effort) = reasoning.as_ref().and_then(|value| value.effort.as_deref())
        && let Some(level) = crate::translation::ir::Effort::parse_name(effort)
            .filter(|level| !matches!(level, crate::translation::ir::Effort::None))
            .map(crate::translation::ir::Effort::chat_name)
            .map(str::to_owned)
    {
        levels.push(level);
        levels = crate::translation::ir::Effort::canonical_levels(&levels);
    }
    let default_effort = reasoning
        .as_ref()
        .and_then(|value| value.default_effort.as_deref().or(value.effort.as_deref()))
        .and_then(crate::translation::ir::Effort::parse_name)
        .filter(|level| !matches!(level, crate::translation::ir::Effort::None))
        .map(crate::translation::ir::Effort::chat_name)
        .map(str::to_owned)
        .filter(|level| levels.contains(level));
    (levels, default_effort)
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct WorkbuddyReasoning {
    supported_efforts: Option<Vec<String>>,
    default_effort: Option<String>,
    effort: Option<String>,
}

/// Parse `GetUsableModels`' `{"models": [{modelId, displayName, maxMode}]}`
/// into [`ProbeModel`]s. Only the id is required; the display name and the
/// Max Mode flag are informational (the relay asks for Max Mode when Cursor
/// says the model needs it). Cursor lists no context window here, so it
/// stays unknown rather than guessed.
fn parse_cursor_models(body: &str) -> anyhow::Result<Vec<ProbeModel>> {
    #[derive(serde::Deserialize)]
    struct List {
        #[serde(default)]
        models: Vec<Entry>,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Entry {
        model_id: Option<String>,
    }
    let list: List = serde_json::from_str(body)?;
    let mut seen = std::collections::HashSet::new();
    let models: Vec<_> = list
        .models
        .into_iter()
        .filter_map(|entry| entry.model_id)
        .map(|id| id.trim().to_owned())
        .filter(|id| !id.is_empty() && seen.insert(id.clone()))
        .map(|id| ProbeModel {
            id,
            rate_multiplier: None,
            context: None,
            max_output: None,
            input_modalities: vec!["image".to_owned()],
            effort_levels: Vec::new(),
            default_effort: None,
            service_tiers: Vec::new(),
        })
        .collect();
    anyhow::ensure!(!models.is_empty(), "Cursor listed no usable models");
    Ok(models)
}

// ---------- OpenAI Codex (ChatGPT subscription catalogue) ----------

/// The model list shapes its answer by the `client_version` query value.
const CODEX_MODELS_URL: &str = "https://chatgpt.com/backend-api/codex/models";

/// GET a Codex backend URL with the account's bearer and return the status
/// and body text.
///
/// Shared by the model list and the quota probe (`quota::openai_codex`). The
/// client refuses redirects, so the bearer and `chatgpt-account-id` never
/// follow a `Location` to another authority. Error messages are fixed text:
/// reqwest's Display can render the URL, and nothing here may echo the bearer.
pub(crate) async fn codex_get(
    url: &str,
    bearer: &crate::openai::OpenaiOAuth,
    transport: &crate::upstream::transport::Transport,
    dns: crate::upstream::Dns,
    proxy: Option<&ProxySpec>,
    version: &str,
) -> anyhow::Result<(u16, String)> {
    let client = codex_client(transport, dns, proxy).await?;
    let response = codex_request(&client, reqwest::Method::GET, url, bearer, None, version)
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("Codex backend request failed"))?;
    let status = response.status().as_u16();
    let body = read_bounded(response)
        .await
        .map_err(|_| anyhow::anyhow!("Codex backend response unreadable"))?;
    Ok((status, body))
}

/// POST a bounded JSON Codex backend request. The request body is sent as-is
/// from a typed caller and is never included in errors or logs.
pub(crate) async fn codex_post(
    url: &str,
    bearer: &crate::openai::OpenaiOAuth,
    body: &[u8],
    transport: &crate::upstream::transport::Transport,
    dns: crate::upstream::Dns,
    proxy: Option<&ProxySpec>,
    version: &str,
) -> anyhow::Result<(u16, String)> {
    anyhow::ensure!(body.len() <= 16 * 1024, "Codex request is too large");
    let client = codex_client(transport, dns, proxy).await?;
    let response = codex_request(
        &client,
        reqwest::Method::POST,
        url,
        bearer,
        Some(body),
        version,
    )
    .send()
    .await
    .map_err(|_| anyhow::anyhow!("Codex backend request failed"))?;
    let status = response.status().as_u16();
    let body = read_bounded(response)
        .await
        .map_err(|_| anyhow::anyhow!("Codex backend response unreadable"))?;
    Ok((status, body))
}

async fn codex_client(
    transport: &crate::upstream::transport::Transport,
    dns: crate::upstream::Dns,
    proxy: Option<&ProxySpec>,
) -> anyhow::Result<reqwest::Client> {
    let resolver = transport.resolver(dns);
    if let Some(spec) = proxy {
        crate::upstream::transport::validate_proxy_endpoint(spec, resolver).await?;
    }
    crate::upstream::proxy::configure_client_builder(
        reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()),
        std::sync::Arc::clone(resolver),
        PROBE_TIMEOUT,
        proxy,
    )?
    .build()
    .map_err(|_| anyhow::anyhow!("Codex probe client unavailable"))
}

/// Build one Codex request without performing I/O. Keeping this separate from
/// the transport makes the vendor contract testable without a mock server.
pub(crate) fn codex_request(
    client: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    bearer: &crate::openai::OpenaiOAuth,
    body: Option<&[u8]>,
    version: &str,
) -> reqwest::RequestBuilder {
    let mut request = client
        .request(method, url)
        .timeout(PROBE_TIMEOUT)
        .bearer_auth(&bearer.access_token)
        .header("chatgpt-account-id", &bearer.account_id)
        .header(reqwest::header::ACCEPT, "application/json")
        .header("originator", "cardinal")
        .header("version", version);
    if let Some(body) = body {
        request = request
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.to_owned());
    }
    request
}

/// Fixed warning categories for the Codex model-list probe. The variants carry no
/// upstream-controlled text, so they are safe to use as structured log fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CodexProbeFailure {
    GithubLatestFallback,
    Request,
    NonSuccess,
    ResponseUnreadable,
    Json,
    Empty,
}

fn codex_probe_failure_category(failure: CodexProbeFailure) -> &'static str {
    match failure {
        CodexProbeFailure::GithubLatestFallback => "github_latest_fallback",
        CodexProbeFailure::Request => "codex_request_failed",
        CodexProbeFailure::NonSuccess => "codex_http_error",
        CodexProbeFailure::ResponseUnreadable => "codex_response_unreadable",
        CodexProbeFailure::Json => "codex_json_invalid",
        CodexProbeFailure::Empty => "codex_models_empty",
    }
}

fn classify_codex_get_error(error: &anyhow::Error) -> CodexProbeFailure {
    if error
        .chain()
        .any(|cause| cause.to_string() == "Codex backend response unreadable")
    {
        CodexProbeFailure::ResponseUnreadable
    } else {
        CodexProbeFailure::Request
    }
}

/// Fetch a ChatGPT-subscription account's Codex model catalogue
/// (`GET /codex/models`). The bearer comes from the caller
/// (`OpenaiTokens::resolve`), so this stays free of the credential store.
pub async fn fetch_openai_codex_models(
    key_id: i64,
    bearer: &crate::upstream::OpenaiBearer,
    transport: &crate::upstream::transport::Transport,
    dns: crate::upstream::Dns,
    proxy: Option<&ProxySpec>,
    version_state: &CodexClientVersion,
) -> anyhow::Result<Vec<ProbeModel>> {
    let current_version = version_state.current();
    let github_version = match crate::upstream::codex_version::fetch_latest(transport, proxy).await
    {
        Ok(version) => Some(version),
        Err(error) => {
            tracing::warn!(
                key_id,
                fallback_version = current_version.as_ref(),
                category = codex_probe_failure_category(CodexProbeFailure::GithubLatestFallback),
                failure_stage = error.stage().as_str(),
                "Codex latest version lookup failed; using fallback version"
            );
            None
        }
    };
    let request_version = github_version
        .as_deref()
        .unwrap_or_else(|| current_version.as_ref());
    let (status, body) = match codex_get(
        &format!("{CODEX_MODELS_URL}?client_version={request_version}"),
        bearer,
        transport,
        dns,
        proxy,
        request_version,
    )
    .await
    {
        Ok(response) => response,
        Err(error) => {
            let failure = classify_codex_get_error(&error);
            tracing::warn!(
                key_id,
                client_version = request_version,
                category = codex_probe_failure_category(failure),
                "Codex model catalogue request failed"
            );
            return Err(error);
        }
    };
    if !(200..300).contains(&status) {
        tracing::warn!(
            key_id,
            client_version = request_version,
            status,
            category = codex_probe_failure_category(CodexProbeFailure::NonSuccess),
            "Codex model catalogue returned a non-success status"
        );
        // The error body is upstream-controlled; the fixed message is all that
        // crosses the admin API.
        anyhow::bail!("模型目录服务拒绝请求 (HTTP {status})");
    }
    let raw_model_count = raw_codex_model_count(&body);
    let models = match parse_codex_models(&body) {
        Ok(models) => models,
        Err(_) => {
            tracing::warn!(
                key_id,
                client_version = request_version,
                category = codex_probe_failure_category(CodexProbeFailure::Json),
                "Codex model catalogue response could not be parsed"
            );
            return Err(anyhow::anyhow!("模型目录响应无效"));
        }
    };
    if models.is_empty() {
        tracing::warn!(
            key_id,
            client_version = request_version,
            category = codex_probe_failure_category(CodexProbeFailure::Empty),
            "Codex model catalogue contained no usable models"
        );
        return Err(anyhow::anyhow!("Codex model catalogue is empty"));
    }
    version_state.update_after_probe(github_version.as_deref(), true);
    tracing::info!(
        key_id,
        client_version = request_version,
        raw_model_count,
        model_count = models.len(),
        "Codex model catalogue fetched"
    );
    Ok(models)
}

fn raw_codex_model_count(body: &str) -> usize {
    let Ok(root) = serde_json::from_str::<serde_json::Value>(body) else {
        return 0;
    };
    [root.get("models"), root.get("data")]
        .into_iter()
        .flatten()
        .find_map(serde_json::Value::as_array)
        .map_or(0, Vec::len)
}

/// Codex advertises tiers as objects (`{"id":"priority","name":"Fast"}`).
/// Accept plain strings as well so an older vendor shape still decodes; any
/// other shape yields no tiers but must never discard the model itself.
fn codex_service_tiers(value: Option<&serde_json::Value>) -> Vec<String> {
    let Some(value) = value else {
        return Vec::new();
    };
    let Some(entries) = value.as_array() else {
        return Vec::new();
    };
    entries
        .iter()
        .filter_map(|entry| match entry {
            serde_json::Value::String(tier) => Some(tier.clone()),
            serde_json::Value::Object(_) => entry
                .get("id")
                .and_then(serde_json::Value::as_str)
                .or_else(|| entry.get("name").and_then(serde_json::Value::as_str))
                .map(str::to_owned),
            _ => None,
        })
        .collect()
}

/// Parse the Codex catalogue: `{"models": [...]}` (a `data` array is read too).
///
/// The id is `slug`, else `id`. An entry whose `visibility` is `hide`/`hidden`
/// is dropped, as oh-my-pi's discovery does. `context_window` and
/// `input_modalities` are kept when present; the effort levels come from
/// `supported_reasoning_levels[].effort` and the default from
/// `default_reasoning_level`, both through the canonical vocabulary.
fn parse_codex_models(body: &str) -> anyhow::Result<Vec<ProbeModel>> {
    #[derive(serde::Deserialize)]
    struct List {
        models: Option<Vec<serde_json::Value>>,
        data: Option<Vec<serde_json::Value>>,
    }
    #[derive(serde::Deserialize)]
    struct Entry {
        slug: Option<String>,
        id: Option<String>,
        visibility: Option<String>,
        context_window: Option<u64>,
        input_modalities: Option<Vec<String>>,
        default_reasoning_level: Option<String>,
        supported_reasoning_levels: Option<Vec<Level>>,
        service_tiers: Option<serde_json::Value>,
    }
    #[derive(serde::Deserialize)]
    struct Level {
        effort: Option<String>,
    }
    use crate::translation::ir::Effort;
    let list: List = serde_json::from_str(body)?;
    let entries = list
        .models
        .or(list.data)
        .ok_or_else(|| anyhow::anyhow!("Codex model list has neither models nor data"))?;
    let mut seen = std::collections::HashSet::new();
    let mut models = Vec::new();
    for raw in entries {
        // One malformed entry must not discard the rest of the catalogue.
        let Ok(entry) = serde_json::from_value::<Entry>(raw) else {
            continue;
        };
        let hidden = entry
            .visibility
            .as_deref()
            .map(|visibility| visibility.trim().to_ascii_lowercase())
            .is_some_and(|visibility| visibility == "hide" || visibility == "hidden");
        let id = [entry.slug, entry.id]
            .into_iter()
            .flatten()
            .map(|id| id.trim().to_owned())
            .find(|id| !id.is_empty());
        let Some(id) = id else { continue };
        if hidden || !seen.insert(id.clone()) {
            continue;
        }
        let levels: Vec<String> = entry
            .supported_reasoning_levels
            .unwrap_or_default()
            .into_iter()
            .filter_map(|level| level.effort)
            .collect();
        let default_effort = entry
            .default_reasoning_level
            .as_deref()
            .and_then(Effort::parse_name)
            .filter(|level| !matches!(level, Effort::None))
            .map(Effort::chat_name)
            .map(str::to_owned);
        models.push(ProbeModel {
            id,
            rate_multiplier: None,
            context: entry.context_window.filter(|window| *window > 0),
            max_output: None,
            input_modalities: normalize_modalities(entry.input_modalities.unwrap_or_default()),
            effort_levels: Effort::canonical_levels(&levels),
            default_effort,
            service_tiers: codex_service_tiers(entry.service_tiers.as_ref()),
        });
    }
    Ok(models)
}
