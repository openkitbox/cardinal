//! One relay attempt: preparation, send, status validation and response handoff.

use super::candidates::Candidate;
use super::dialects::{
    ChatFixups, conversation_seed, conversation_seed_from_raw, fill_missing_reasoning,
    fill_missing_reasoning_pending, is_deepseek_model, is_glm_upstream, is_opencode_upstream,
    join_split_tool_call_turns, join_split_tool_call_turns_pending, vendor_thinking_off_fields,
};
use super::dispatch::{DispatchDeps, RelayRequest};
use super::payload::{PAYLOAD_TARGET, truncate_payload};
use super::policy::{service_tier_allowed, service_tier_forced};
use super::vendor_auth::{Auth, ModelSession, cursor_headers, cursor_requires_max_mode};
use crate::store::ModelPrice;
use crate::upstream::cursor_tokens::CursorBearer;

use super::prepare::EFFORT_TARGET;
use super::prepare::{ClientIr, PreparedBody, WireTweaks, chat_dialect, prepare_translated};

use super::streaming::{CursorHandle, RelayOutcome, StreamPump};

use super::ProtocolId;
use super::{failover, optional, prompt_cache};
use crate::capabilities;
use crate::credentials::KeyCredential;
use crate::openai_tier::OpenAiServiceTier;
use crate::protocol::{self, ProtocolError, TargetView};
use crate::translation;

use crate::translation::ir::Effort;
use crate::upstream::ProxySpec;
use crate::upstream::cursor_run;
use crate::upstream::transport;
use serde_json::Value;

/// Execute one relay attempt (non-streaming and streaming share preparation and send; streaming only takes response headers).
pub(super) async fn attempt(
    ctx: &AttemptContext<'_>,
    price: Option<&ModelPrice>,
    request: &RelayRequest,
    client_ir: &mut ClientIr,
    request_id: &str,
    deadline: std::time::Instant,
    fresh_connection: bool,
) -> Result<RelayOutcome, failover::AttemptError> {
    let cache_caller_key_id = request
        .principal
        .as_ref()
        .filter(|_| {
            ctx.capability.protocol == ProtocolId::Kiro && prompt_cache::prices_cache_reads(price)
        })
        .map(|principal| principal.key_id);
    if !request.stream {
        attempt_json(
            ctx,
            cache_caller_key_id,
            request,
            client_ir,
            deadline,
            fresh_connection,
        )
        .await
    } else {
        attempt_stream(
            ctx,
            cache_caller_key_id,
            request,
            client_ir,
            request_id,
            deadline,
            fresh_connection,
        )
        .await
    }
}

pub(super) enum Skip {
    Invalid,
    Unserved,
    StreamRequired,
}

/// Decisions and borrows shared by all retries on the selected account.
pub(super) struct AttemptContext<'a> {
    pub(super) deps: &'a DispatchDeps,
    pub(super) candidate: &'a Candidate,
    pub(super) capability: capabilities::Capability,
    pub(super) proxy: Option<ProxySpec>,
    pub(super) exchange: Option<KeyCredential<'a>>,
    pub(super) model_session: ModelSession<'a>,
    pub(super) workbuddy_build: Option<capabilities::Build>,
    vendor_skip: &'static [&'static str],
    fixups: ChatFixups,
    route_efforts: Option<&'a [Effort]>,
    public_api: bool,
    codex: bool,
}
impl<'a> AttemptContext<'a> {
    pub(super) fn select(
        deps: &'a DispatchDeps,
        candidate: &'a Candidate,
        request: &RelayRequest,
        route_efforts: Option<&'a [Effort]>,
        session_seed: &'a mut Option<String>,
        explicit_key: Option<&'a str>,
        forwarded: Option<&'a str>,
    ) -> Result<Self, Skip> {
        let protocol = request.protocol;
        let provider = &candidate.provider;
        let target_model = candidate.upstream_model.as_str();
        // Parse the account's proxy once at the resolve boundary; the parsed
        // spec is borrowed by AttemptContext and every send on this candidate.
        let proxy = candidate.proxy();
        // Per-candidate protocol selection, passthrough-first: an exact protocol
        // match relays natively at the capability's endpoint; otherwise the
        // capability table's preferred translation target (a candidate that can
        // do neither is skipped — translation makes a candidate usable, never
        // reorders them). Anthropic rows carrying `claude_only` (aggregator
        // vendors) additionally gate on Claude model ids.
        let caps = capabilities::capabilities(
            &provider.name,
            &provider.protocol,
            &provider.base_url,
            &provider.auth_scheme,
        );
        // The public OpenAI API serves this gateway exclusively through
        // Responses; Chat clients take the existing Chat→Responses translation.
        // Only the capability selection changes — the client's protocol and
        // body stay untouched.
        let public_api = capabilities::openai::is_public_api(&provider.name, &provider.base_url);
        let client_protocol = if protocol == ProtocolId::OpenAiChat && public_api {
            ProtocolId::OpenAiResponses
        } else {
            protocol
        };
        let Some(capability) = capabilities::select(&caps, client_protocol, target_model) else {
            if caps.is_empty() {
                tracing::warn!(
                    "provider {} has an invalid protocol or credential scheme; skipping candidate",
                    provider.name
                );
            } else {
                tracing::info!(
                    provider = provider.name.as_str(),
                    key = candidate.key.label.as_str(),
                    "no capability serves the {} protocol; skipping candidate",
                    client_protocol.as_str()
                );
            }
            return Err(if caps.is_empty() {
                Skip::Invalid
            } else {
                Skip::Unserved
            });
        };
        // Gemini bakes the upstream model into the URL; substitute the pattern's
        // `{model}` placeholder now that the candidate's target model is known.
        let capability = capabilities::resolve_for_model(capability, target_model);
        let workbuddy_build = capabilities::Build::of(&provider.name);
        if let Some(build) = workbuddy_build {
            let allowed = reqwest::Url::parse(&capability.endpoint)
                .ok()
                .and_then(|url| {
                    url.host_str()
                        .map(|host| capabilities::workbuddy::host_allowed(build, host))
                })
                .unwrap_or(false);
            if !allowed {
                tracing::warn!(
                    provider = provider.name.as_str(),
                    key = candidate.key.label.as_str(),
                    "WorkBuddy endpoint host is not allowed; skipping candidate"
                );
                return Err(Skip::Unserved);
            }
        }
        // A ChatGPT Codex account's key kind decides (one provider row can hold
        // many accounts). The backend only streams, and the gateway does not
        // aggregate its SSE into a JSON reply: a non-streaming client cannot be
        // served here, so this candidate is skipped like any unservable one.
        let codex = candidate.key.auth_kind == "openai_oauth";
        let service_tier_supported = candidate.service_tier_supported(public_api);
        // A configured tier is a contract with two specific exits. A candidate
        // that cannot satisfy it is dropped here, like any other unservable
        // candidate, so later candidates still get their turn. This is a
        // configuration mismatch, not a vendor outage: no cooldown (`unserved`).
        if !service_tier_allowed(
            candidate.service_tier,
            public_api,
            codex,
            service_tier_supported,
        ) {
            tracing::warn!(
                provider = provider.name.as_str(),
                key = candidate.key.label.as_str(),
                model = target_model,
                "service tier is not supported by this upstream; skipping candidate"
            );
            return Err(Skip::Invalid);
        }
        if codex && !request.stream {
            tracing::info!(
                provider = provider.name.as_str(),
                key = candidate.key.label.as_str(),
                "the Codex backend only streams; skipping candidate for a non-streaming request"
            );
            return Err(Skip::StreamRequired);
        }
        if codex && !capabilities::codex::is_backend_endpoint(&capability.endpoint) {
            // Fail closed: the bearer is minted for ChatGPT and goes nowhere else.
            tracing::warn!(
                provider = provider.name.as_str(),
                key = candidate.key.label.as_str(),
                "an OpenAI OAuth key is attached to a provider outside the ChatGPT backend; skipping candidate"
            );
            return Err(Skip::Unserved);
        }
        if session_seed.is_none()
            && (codex && explicit_key.is_none()
                || is_opencode_upstream(&capability.endpoint)
                || workbuddy_build.is_some())
        {
            *session_seed = Some(match request.raw_chat() {
                Some(raw) => conversation_seed_from_raw(raw),
                None => conversation_seed(&request.body),
            });
        }
        let exchange = if candidate.key.auth_kind == "zcode_oauth" {
            let Some(bundle) = candidate.key.zcode_oauth() else {
                tracing::warn!(
                    key_id = candidate.key.id,
                    "ZCode provider key has no OAuth bundle; skipping candidate"
                );
                return Err(Skip::Unserved);
            };
            Some(KeyCredential::ZcodeOauth(bundle))
        } else if capability.protocol == ProtocolId::Cursor {
            Some(match candidate.key.cursor_oauth() {
                Some(bundle) => KeyCredential::CursorOauth(bundle),
                None => KeyCredential::Static(candidate.credential()),
            })
        } else {
            None
        };
        // Zhipu GLM passthrough fixup: the 5.x always-thinking models reject
        // `thinking: {"type": "disabled"}` (HTTP 400, code 1210 — "该模型始终思考，
        // 不支持关闭思考；请使用 low、high 或 max"). The field never reaches the
        // wire: prepare omits it for this candidate via the skip list (no body
        // copy). Per candidate: a later non-glm candidate must see the client's
        // original body — it does; the tree is never touched.
        let vendor_skip = if codex {
            // The Codex backend refuses sampling controls and output caps.
            capabilities::codex::SKIP_FIELDS
        } else {
            vendor_thinking_off_fields(
                &provider.name,
                &provider.base_url,
                target_model,
                protocol,
                capability.protocol,
                request.has_top_level_field("thinking"),
            )
        };
        if !vendor_skip.is_empty() {
            tracing::info!(
                provider = provider.name.as_str(),
                model = target_model,
                "always-thinking upstream: stripped thinking field"
            );
        }
        // Chat upstreams only (the native anthropic surface's behavior is
        // unverified, so it keeps the client's encoding), and candidate-scoped: a
        // non-GLM, non-DeepSeek sibling in the same route sees the client's original
        // body untouched.
        let fixups = ChatFixups {
            strip_glm_images: capability.protocol == ProtocolId::OpenAiChat
                && is_glm_upstream(&provider.name, &provider.base_url),
            // Any candidate serving a DeepSeek model — the official API, OpenCode
            // Go/Zen, Command Code, a later reseller — obeys the same thinking dialect
            // (see [`is_deepseek_model`]).
            deepseek_dialect: capability.protocol == ProtocolId::OpenAiChat
                && is_deepseek_model(target_model),
        };
        Ok(Self {
            deps,
            candidate,
            capability,
            proxy,
            exchange,
            model_session: ModelSession {
                body_seed: session_seed.as_deref(),
                explicit_key,
                forwarded,
            },
            workbuddy_build,
            vendor_skip,
            fixups,
            route_efforts,
            public_api,
            codex,
        })
    }

    pub(super) fn codex(&self) -> bool {
        self.codex
    }

    pub(super) async fn classify_failure(
        &self,
        error: &failover::AttemptError,
    ) -> failover::Failure {
        let candidate = self.candidate;
        let provider = &candidate.provider;
        let key_id = candidate.rest_key();
        let DispatchDeps {
            pool,
            transport,
            opencode_tokens,
            smart_cache,
            route_cache,
            activity,
            failover,
            opencode_refresh,
            ..
        } = self.deps;
        let proxy = &self.proxy;
        let mut failure = failover::classify(error);
        // Every key-blaming failure advances the generation before any
        // await in the error path, so an in-flight success that started
        // earlier cannot clear the newer streak (Quota/Credit/Unserved
        // and coalesced Rate included).
        let mut failure_marked = false;
        if failure.marks_failure_generation() {
            failover.failures().mark_failure(key_id);
            failure_marked = true;
        }
        // OpenCode Go OAuth 429s ask the vendor's exact console status
        // before finalizing the failure: an exhausted window earns a
        // trusted quota rest at its real reset, while a healthy status
        // proves the refusal is a short rate/concurrency limit (not a
        // body-word quota rest). The shared quota probe path owns the
        // credential, parser, persistence and SmartCache update.
        if error.is_rate_limited()
            && candidate.key.auth_kind == "opencode_oauth"
            && crate::quota::is_opencode_go(&provider.name, &provider.base_url)
        {
            let refreshed = crate::quota::refresh_opencode_go_status(
                crate::quota::OpencodeProbeInput {
                    pool,
                    transport,
                    tokens: opencode_tokens,
                    key_id,
                    provider_name: &provider.name,
                    base_url: &provider.base_url,
                    dns: provider.dns,
                    proxy: proxy.as_ref(),
                },
                smart_cache,
                activity,
                opencode_refresh,
            )
            .await;
            let retry_after = error
                .retry_after_duration()
                .and_then(|d| jiff::SignedDuration::try_from(d).ok());
            let short_failure = failover::rate_failure_for_429(error).unwrap_or(failure);
            failure = failover::refine_opencode_go_failure(
                failure,
                refreshed.status,
                refreshed.quota.as_ref(),
                refreshed.active_until,
                retry_after,
                short_failure,
                jiff::Timestamp::now(),
            );
        }
        if !failure_marked && failure.marks_failure_generation() {
            failover.failures().mark_failure(key_id);
        }
        // A quota refusal with no word of when (static keys only, and only
        // when the account actually enters cooldown): ask the vendor's own
        // quota endpoint whether a window reports its reset — rest to that
        // instead of re-probing every 15 minutes for the rest of the month.
        if !route_cache
            .key_ignores_errors(key_id)
            .unwrap_or(candidate.key.ignore_errors)
            && matches!(
                failure,
                failover::Failure::Quota {
                    reset_until: None,
                    ..
                }
            )
            && let Some(api_key) = candidate.key.api_key.as_deref()
        {
            let reset = probe_quota_reset(
                provider.name.as_str(),
                provider.base_url.as_str(),
                api_key,
                provider.dns,
                transport,
                proxy.as_ref(),
            )
            .await;
            failure = failover::Failure::Quota {
                reset_until: reset,
                source: failover::QuotaResetSource::Body,
            };
        }
        failure
    }
}

/// Ask the vendor's quota endpoint when a quota-refused key's window resets.
/// The binding constraint is the latest-stated reset among the windows — a
/// monthly exhaustion outlasts the weekly one. This fallback is for static
/// keys only: an OAuth row has no api_key, and OpenCode Go OAuth 429s refresh
/// through the shared token manager instead. `None` = no source, probe
/// failure, or no forward-looking reset; the caller then rests the default.
async fn probe_quota_reset(
    provider_name: &str,
    base_url: &str,
    api_key: &str,
    dns: crate::upstream::Dns,
    transport: &crate::upstream::transport::Transport,
    proxy: Option<&ProxySpec>,
) -> Option<jiff::Timestamp> {
    let quota = crate::quota::fetch_quota(
        provider_name,
        base_url,
        api_key,
        None,
        dns,
        transport,
        proxy,
    )
    .await?;
    let now = jiff::Timestamp::now();
    let reset = super::smart::exhausted_reset(&quota.windows, now)?;
    tracing::info!(provider = provider_name, %reset, "quota refused: resting until the vendor's stated window reset");
    Some(reset)
}

#[derive(Clone, Copy)]
struct SendContext {
    stream: bool,
    cache_caller_key_id: Option<i64>,
    deadline: std::time::Instant,
    fresh_connection: bool,
}

/// Shared send for both attempt flavors: prepare (passthrough or translated),
/// send, and status validation. The returned response is finished by the
/// caller (stream reader vs bounded body read).
///
/// A strict upstream that 400/422s on an optional request field it doesn't
/// know (Mistral's extra_forbidden for OpenCode's `store`) is
/// asked again without the fields it named, and the refusal is remembered in
/// `unfit` so later requests pre-strip instead of paying the round-trip.
async fn send_attempt(
    ctx: &AttemptContext<'_>,
    target_model: &str,
    request: &RelayRequest,
    client_ir: &mut ClientIr,
    send: SendContext,
) -> Result<Sent, failover::AttemptError> {
    let SendContext {
        stream,
        deadline,
        fresh_connection,
        cache_caller_key_id,
    } = send;
    let candidate = ctx.candidate;
    let provider = &candidate.provider;
    let provider_name = provider.name.as_str();
    let provider_id = provider.id;
    let dns = provider.dns;
    let proxy = ctx.proxy.as_ref();
    let transport = &ctx.deps.transport;
    let unfit = ctx.deps.failover.unfit();
    let capability = &ctx.capability;
    let protocol = capability.protocol;
    let vendor_skip = ctx.vendor_skip;
    let fixups = ctx.fixups;
    let dial = capabilities::effort_dial(provider_name, target_model);
    let supported_efforts = candidate.supported_efforts.as_deref();
    let default_effort = candidate.default_effort;
    let route_efforts = ctx.route_efforts;
    let workbuddy_build = ctx.workbuddy_build;
    let service_tier = candidate.service_tier;
    let mut auth = Auth::resolve(ctx).await?;
    let kas_call = (protocol == ProtocolId::Kiro).then(crate::kiro::KasCall::default);
    let Some(forced) = service_tier_forced(service_tier, ctx.public_api, ctx.codex()) else {
        return Err(failover::AttemptError::Protocol(
            ProtocolError::UnsupportedApi,
        ));
    };
    let target = TargetView {
        protocol,
        endpoint: &capability.endpoint,
        stream_endpoint: capability.stream_endpoint.as_deref(),
        upstream_model: target_model,
        kas_call: kas_call.as_ref(),
        forced,
        required: if ctx.codex() {
            capabilities::codex::REQUIRED_FIELDS
        } else {
            &[]
        },
    };

    // Fields the wire must not carry, all known before the send: the vendor
    // fixup's (GLM always-thinking `thinking`) plus every optional field this
    // upstream is already known to refuse. Prepare
    // omits them while it builds the body — no parse/re-serialize strip
    // round-trip — and kernel-injected fields (chat's `stream_options`,
    // responses' `store` pin) honor the skip the same way the old
    // strip-after-prepare did.
    let mut skip: Vec<&'static str> = vendor_skip.to_vec();
    skip.extend(unfit.refused_fields(provider_id, protocol));
    if service_tier == OpenAiServiceTier::Standard {
        // Standard means "no tier on the wire", even when the client sent one.
        // A forced field would override the skip, so there is none in this arm.
        skip.push("service_tier");
    }
    // Apply only the planned leaves to an empty value, never to the history.
    // Re-prepares reuse the same candidate-specific effort and diagnostic.
    let mut effort = Value::Null;
    if request.protocol == protocol {
        let effort_target = translation::effort_clamp::EffortTarget {
            route: route_efforts,
            snapshot: supported_efforts.unwrap_or(&[]),
            default: default_effort.unwrap_or(Effort::Medium),
            dial,
        };
        let rewrites = match request.raw_chat() {
            Some(raw) => {
                let view = raw.effort_view();
                translation::effort_clamp::plan(protocol, &view, &effort_target)
            }
            None => translation::effort_clamp::plan(protocol, &request.body, &effort_target),
        };
        if let Some((from, to)) = translation::effort_clamp::apply(&mut effort, &rewrites) {
            tracing::debug!(
                target: EFFORT_TARGET,
                model = target_model,
                provider_id,
                from,
                to,
                "effort normalized for upstream"
            );
        }
    }
    let resolved_chat_dialect = match request.raw_chat() {
        Some(raw) if request.protocol == protocol => {
            let view = raw.effort_view();
            chat_dialect(
                provider_name,
                target_model,
                &view,
                workbuddy_build.is_some(),
                protocol,
                &effort,
            )
        }
        _ => {
            let body = request
                .try_body_value()
                .map_err(failover::AttemptError::Protocol)?;
            chat_dialect(
                provider_name,
                target_model,
                body,
                workbuddy_build.is_some(),
                protocol,
                if request.protocol == protocol {
                    &effort
                } else {
                    &Value::Null
                },
            )
        }
    };
    let use_raw_chat = request.protocol == protocol
        && protocol == ProtocolId::OpenAiChat
        && !fixups.deepseek_dialect
        && !fixups.strip_glm_images
        && !resolved_chat_dialect.system_first
        && !resolved_chat_dialect.developer_as_system
        && request.raw_chat().is_some();
    // Per-candidate Chat-body adaptations when Value materialization is needed:
    //   GLM: inline images arrive as data URIs, stripped at wire-render time.
    //   DeepSeek: split tool calls and missing reasoning are detected read-only
    //   first and materialized as ONE owned copy only when work exists.
    let passthrough_body = if request.protocol == protocol && !use_raw_chat {
        let base_body = request
            .try_body_value()
            .map_err(failover::AttemptError::Protocol)?;
        let mut body = std::borrow::Cow::Borrowed(base_body);
        if fixups.deepseek_dialect
            && (join_split_tool_call_turns_pending(base_body)
                || fill_missing_reasoning_pending(base_body))
        {
            let owned = body.to_mut();
            join_split_tool_call_turns(owned);
            fill_missing_reasoning(owned);
        }
        Some(body)
    } else {
        None
    };
    // Kiro: the scope a simulated cache read is confined to (account, caller,
    // upstream model); `None` keeps every other attempt out of the cache.
    let prompt_scope = cache_caller_key_id.map(|caller_key_id| prompt_cache::Scope {
        account_key_id: candidate.key.id,
        caller_key_id,
        model: target_model,
    });
    // Only the first preparation digests the prompt: a re-prepare strips
    // optional fields or rotates the profile, neither of which is prompt, so it
    // passes no scope and skips the hashing.
    let mut prepare = |fields: &[&str],
                       profile_arn: Option<&str>,
                       prompt_scope: Option<prompt_cache::Scope<'_>>,
                       cursor_max_mode: bool| {
        if use_raw_chat && let Some(raw) = request.raw_chat() {
            protocol::openai_chat::prepare_raw_with_effort(
                raw.fields(),
                raw.raw_bytes().len(),
                &target,
                stream,
                fields,
                resolved_chat_dialect,
                &effort,
            )
            .map(|prepared| PreparedBody {
                prepared,
                prompt_prefix: None,
            })
        } else if let Some(body) = passthrough_body.as_deref() {
            protocol::prepare_with_effort(
                body,
                &target,
                stream,
                fields,
                fixups.strip_glm_images,
                resolved_chat_dialect,
                &effort,
            )
            .map(|prepared| PreparedBody {
                prepared,
                prompt_prefix: None,
            })
        } else {
            let source_body = request.try_body_value()?;
            prepare_translated(
                source_body,
                client_ir,
                request.protocol,
                protocol,
                &target,
                stream,
                WireTweaks {
                    skip: fields,
                    fixups,
                    supported_efforts,
                    route_efforts,
                    dial,
                    chat_dialect: resolved_chat_dialect,
                    kiro_profile_arn: profile_arn,
                    prompt_scope,
                    cursor_max_mode,
                },
            )
        }
    };
    let PreparedBody {
        mut prepared,
        prompt_prefix,
    } = prepare(&skip, auth.profile_arn(), prompt_scope, false)
        .map_err(failover::AttemptError::Protocol)?;
    // Cursor: two HTTP legs driven as one Run, with its own retry rules (no
    // optional-field strips — the body is protobuf the kernel wrote), so it
    // leaves the HTTP loop below.
    if let Auth::Cursor(credential, bearer) = auth {
        return send_cursor(
            ctx,
            credential,
            bearer,
            prepared,
            |max_mode| {
                prepare(&skip, None, None, max_mode)
                    .map(|body| body.prepared)
                    .map_err(failover::AttemptError::Protocol)
            },
            deadline,
        )
        .await;
    }
    let mut headers = auth.headers(&ctx.capability.endpoint, ctx.model_session);
    let query_pairs = auth.query_pairs();
    let mut rounds = 0u32;
    let mut refreshed = false;
    let mut use_fresh_connection = fresh_connection;
    loop {
        let fresh = use_fresh_connection;
        use_fresh_connection = false;
        let sent = if fresh {
            transport
                .send_with_headers_with_proxy_fresh(
                    &prepared,
                    dns,
                    &headers,
                    &query_pairs,
                    proxy,
                    deadline,
                )
                .await
        } else {
            transport
                .send_with_headers_with_proxy(
                    &prepared,
                    dns,
                    &headers,
                    &query_pairs,
                    proxy,
                    deadline,
                )
                .await
        };
        let response = match sent {
            Ok(response) => response,
            Err(error) => {
                if !refreshed
                    && matches!(&error, transport::TransportError::InvalidBody)
                    && auth.refresh(ctx, None, &[], prepared.body.len()).await?
                {
                    refreshed = true;
                    headers = auth.headers(&ctx.capability.endpoint, ctx.model_session);
                    continue;
                }
                return Err(failover::AttemptError::Transport(error));
            }
        };
        let status = response.status().as_u16();
        // Only 2xx is a success. Redirects are never followed (the credential
        // must not reach another authority), so a 3xx is a failed attempt too.
        if (200..300).contains(&status) {
            // The vendor accepted this prompt; the cache is read and written
            // only once the attempt completes (the caller settles it).
            let cache_read = prompt_prefix
                .map(|prefix| prompt_cache::PendingRead::new(&ctx.deps.prompt_cache, prefix));
            return Ok(Sent {
                status,
                upstream: Upstream::Http(response),
                protocol,
                cache_read,
            });
        }
        // Capture the vendor's error body (bounded, best-effort: an unreadable body
        // still yields the Status error, just without evidence) so the relay can
        // classify the failure and the attempt log shows the vendor's own words.
        let response_headers = response.headers().clone();
        let body = transport
            .read_body(response, transport::MAX_ERROR_BODY, deadline)
            .await
            .unwrap_or_default();
        if !refreshed
            && auth
                .refresh(ctx, Some(status), &body, prepared.body.len())
                .await?
        {
            refreshed = true;
            headers = auth.headers(&ctx.capability.endpoint, ctx.model_session);
            if protocol == ProtocolId::Kiro {
                // Refresh may change the profile ARN, never the logical KAS call.
                prepared = prepare(&skip, auth.profile_arn(), None, false)
                    .map_err(failover::AttemptError::Protocol)?
                    .prepared;
            }
            continue;
        }
        // Refusal detection skips Anthropic upstreams (its API never names
        // request fields in errors).
        // Both refusal readers answer nothing outside 400/422, so any other
        // status skips the parse of the sent body.
        if protocol != ProtocolId::AnthropicMessages
            && rounds < optional::MAX_STRIP_ROUNDS
            && (status == 400 || status == 422)
            && let Ok(sent) = serde_json::from_slice::<Value>(&prepared.body)
        {
            let refused = optional::refused_optional(status, &body, &sent);
            if !refused.is_empty() {
                // Extend the skip list and rebuild the wire from the still-available
                // client tree — cheaper than parsing and re-serializing the wire
                // body, and it covers kernel-injected fields identically.
                skip.extend(refused.iter().copied());
                if let Ok(PreparedBody {
                    prepared: retried, ..
                }) = prepare(&skip, auth.profile_arn(), None, false)
                {
                    for field in &refused {
                        unfit.record(provider_id, protocol, field);
                    }
                    tracing::info!(
                        provider_id,
                        protocol = protocol.as_str(),
                        ?refused,
                        "upstream refused optional fields; stripped, retrying"
                    );
                    prepared = retried;
                    rounds += 1;
                    continue;
                }
            } else if optional::carries_json_object(&sent)
                && optional::refuses_json_mode(status, &body)
            {
                // A node without JSON output mode names no field. Ask once more
                // without the mode; not learned, because the next request may
                // land on a node that has it (see `optional::refuses_json_mode`).
                skip.push(optional::JSON_MODE_FIELD);
                if let Ok(PreparedBody {
                    prepared: retried, ..
                }) = prepare(&skip, auth.profile_arn(), None, false)
                {
                    tracing::info!(
                        provider_id,
                        protocol = protocol.as_str(),
                        "upstream refused JSON output mode; dropped response_format, retrying"
                    );
                    prepared = retried;
                    rounds += 1;
                    continue;
                }
            }
        }
        let redacted = auth.redact(&body);
        let body = match redacted {
            Some(redacted) => bytes::Bytes::from(redacted),
            None => bytes::Bytes::from(body),
        };
        return Err(
            match transport::status_error(status, &response_headers, body) {
                Some(error) => failover::AttemptError::Transport(error),
                // Unreachable (a non-2xx status always classifies), kept total without panicking.
                None => failover::AttemptError::Transport(transport::TransportError::InvalidBody),
            },
        );
    }
}

async fn send_cursor(
    ctx: &AttemptContext<'_>,
    credential: &KeyCredential<'_>,
    mut bearer: std::sync::Arc<CursorBearer>,
    mut prepared: protocol::Prepared,
    mut reprepare: impl FnMut(bool) -> Result<protocol::Prepared, failover::AttemptError>,
    deadline: std::time::Instant,
) -> Result<Sent, failover::AttemptError> {
    let key_id = ctx.candidate.key.id;
    let dns = ctx.candidate.provider.dns;
    let proxy = ctx.proxy.as_ref();
    let mut headers = cursor_headers(
        bearer.access_token(),
        bearer.team_id(),
        ctx.model_session.forwarded,
    );
    let mut refreshed = false;
    let mut max_mode = false;
    loop {
        let error = match cursor_run::open(
            &ctx.deps.transport,
            dns,
            proxy,
            &prepared,
            &headers,
            deadline,
        )
        .await
        {
            Ok(run) => {
                return Ok(Sent {
                    status: run.status,
                    upstream: Upstream::Cursor {
                        run: Box::new(run),
                        bearer: std::sync::Arc::clone(&bearer),
                    },
                    protocol: ProtocolId::Cursor,
                    cache_read: None,
                });
            }
            Err(error) => error,
        };
        let transport::TransportError::Status { status, body, .. } = &error else {
            return Err(failover::AttemptError::Transport(error));
        };
        if !refreshed && *status == 401 {
            refreshed = true;
            bearer = ctx
                .deps
                .cursor_tokens
                .resolve_forced(
                    &ctx.deps.pool,
                    key_id,
                    credential,
                    bearer.access_token(),
                    dns,
                    proxy,
                )
                .await
                .map_err(failover::AttemptError::CursorTokenError)?;
            headers = cursor_headers(
                bearer.access_token(),
                bearer.team_id(),
                ctx.model_session.forwarded,
            );
            tracing::warn!(
                key_id,
                "Cursor rejected the bearer; refreshed once, opening the Run again"
            );
            continue;
        }
        if !max_mode && cursor_requires_max_mode(body) {
            max_mode = true;
            prepared = reprepare(true)?;
            tracing::info!(
                key_id,
                "Cursor requires Max Mode for this model; asking again with it"
            );
            continue;
        }
        // Cursor's words may echo the bearer it rejected; excise it before the
        // body becomes the attempt's error.
        let redacted = crate::providers::AuthSchemeMaterial::new(
            crate::providers::AuthScheme::Bearer,
            bearer.access_token(),
        )
        .redact(body);
        return Err(failover::AttemptError::Transport(match redacted {
            Some(redacted) => transport::TransportError::Status {
                status: *status,
                retry_after: None,
                reset_header: None,
                body: bytes::Bytes::from(redacted),
            },
            None => error,
        }));
    }
}

// Price per request is computed at the attempt sites; the model-level price
// row carries every unit the formula needs (see store::ModelPrice::cost_split).

/// Streaming attempt: send prepared, validate the status, then return the StreamReader and pump.
async fn attempt_stream(
    ctx: &AttemptContext<'_>,
    cache_caller_key_id: Option<i64>,
    request: &RelayRequest,
    client_ir: &mut ClientIr,
    request_id: &str,
    deadline: std::time::Instant,
    fresh_connection: bool,
) -> Result<RelayOutcome, failover::AttemptError> {
    let target_model = &ctx.candidate.upstream_model;
    let Sent {
        status,
        upstream,
        protocol,
        cache_read,
    } = send_attempt(
        ctx,
        target_model,
        request,
        client_ir,
        SendContext {
            cache_caller_key_id,
            stream: true,
            deadline,
            fresh_connection,
        },
    )
    .await?;
    let (reader, cursor) = match upstream {
        Upstream::Http(response) => (
            ctx.deps.transport.stream(response, deadline, protocol),
            None,
        ),
        // The Run's driver already split the downlink into frames; the reader
        // takes them with the same idle/total bounds as an HTTP body.
        Upstream::Cursor { run, bearer } => {
            let cursor_run::Run { frames, report, .. } = *run;
            (
                ctx.deps.transport.stream_frames(frames, deadline),
                Some(cursor_handle(ctx, report, bearer)),
            )
        }
    };
    let reader = Box::new(reader);

    let pump = if request.protocol == protocol {
        StreamPump::PassThrough {
            decoder: protocol::Decoder::new(protocol, ctx.candidate.context_window),
        }
    } else {
        // Translation: synthesize frames in the client protocol.
        let translator = translation::stream::StreamTranslator::new(
            request.protocol,
            protocol,
            target_model,
            request_id,
        )
        .ok_or(failover::AttemptError::Protocol(
            ProtocolError::UnsupportedApi,
        ))?;
        StreamPump::Translated {
            upstream: protocol,
            translator,
            context_window: ctx.candidate.context_window,
            cache_read,
        }
    };
    Ok(RelayOutcome::Stream {
        status,
        reader,
        pump,
        cursor,
    })
}

/// Hand the Run report and the final bearer to deferred usage reconciliation.
fn cursor_handle(
    ctx: &AttemptContext<'_>,
    report: tokio::sync::oneshot::Receiver<cursor_run::RunReport>,
    bearer: std::sync::Arc<CursorBearer>,
) -> CursorHandle {
    CursorHandle {
        report,
        bearer,
        usage: std::sync::Arc::clone(&ctx.deps.cursor_usage),
        key_id: ctx.candidate.key.id,
        dns: ctx.candidate.provider.dns,
    }
}

/// Non-streaming: observe passthrough responses or translate back to the caller.
async fn attempt_json(
    ctx: &AttemptContext<'_>,
    cache_caller_key_id: Option<i64>,
    request: &RelayRequest,
    client_ir: &mut ClientIr,
    deadline: std::time::Instant,
    fresh_connection: bool,
) -> Result<RelayOutcome, failover::AttemptError> {
    let target_model = &ctx.candidate.upstream_model;
    let Sent {
        status,
        upstream,
        protocol,
        cache_read,
    } = send_attempt(
        ctx,
        target_model,
        request,
        client_ir,
        SendContext {
            cache_caller_key_id,
            stream: false,
            deadline,
            fresh_connection,
        },
    )
    .await?;
    let limit = ctx.deps.transport.limits().max_json_bytes;
    let (body, cursor) = match upstream {
        Upstream::Http(response) => (
            ctx.deps
                .transport
                .read_body(response, limit, deadline)
                .await
                .map_err(failover::AttemptError::Transport)?,
            None,
        ),
        // The whole Run as one Connect-framed body: the kernel's aggregate
        // decode reads it exactly as it would read a streamed one.
        Upstream::Cursor { mut run, bearer } => {
            let body = run
                .collect(limit, deadline)
                .await
                .map_err(failover::AttemptError::Transport)?;
            (body, Some(cursor_handle(ctx, run.report, bearer)))
        }
    };

    let mut observed = if request.protocol == protocol {
        // Passthrough: observe per the target protocol.
        protocol::parse_json(protocol, &body, ctx.candidate.context_window)
            .map_err(failover::AttemptError::Protocol)?
    } else {
        // Translation: upstream response → IR → source-protocol shape.
        let upstream_dialect =
            translation::dialect(protocol).map_err(failover::AttemptError::Protocol)?;
        let source_dialect =
            translation::dialect(request.protocol).map_err(failover::AttemptError::Protocol)?;
        let mut ir = (upstream_dialect.response_to_ir)(&body, ctx.candidate.context_window)
            .map_err(failover::AttemptError::Protocol)?;
        // Kiro reports no model identity. The client body must still carry a
        // sensible model, so fill an empty one with the model this attempt
        // actually requested (never an invented id). The ledger keeps the
        // evidence honest: an absent upstream model stays `None` there and
        // falls back to the requested target (AttemptLog::from_observed).
        let reported_model = !ir.model.is_empty();
        if !reported_model {
            ir.model = target_model.to_owned();
        }
        // A Cursor Run that reported no usage inline (a tool step, or a turn
        // that ended without counters): the dashboard's count
        // (or the estimate) goes into the client body and the ledger alike.
        if ir.usage.is_none()
            && let Some(handle) = cursor
        {
            ir.usage = handle.settle().await;
        }
        // The body parsed, so the attempt completed: settle the simulated
        // cache read. The client body and the ledger read the same split.
        let cache_hit = cache_read.and_then(prompt_cache::PendingRead::settle);
        ir.usage = prompt_cache::with_hit(ir.usage.take(), cache_hit);
        let bytes =
            (source_dialect.emit_response_json)(&ir).map_err(failover::AttemptError::Protocol)?;
        if request.payload_log {
            tracing::debug!(target: PAYLOAD_TARGET, direction = "upstream_response", translated = true, body = %truncate_payload(&String::from_utf8_lossy(&bytes), bytes.len()));
        }
        let terminal = match ir.stop {
            translation::ir::IrStop::Length | translation::ir::IrStop::Other(_) => {
                protocol::Terminal::Incomplete
            }
            translation::ir::IrStop::Stop | translation::ir::IrStop::ToolUse => {
                protocol::Terminal::Completed
            }
        };
        return Ok(RelayOutcome::Json {
            status,
            body: bytes,
            observed: protocol::ObservedResponse {
                // A translated upstream that reported no token usage stays
                // unknown; the ledger must not record fabricated zeroes. The
                // same value is already in the client body (Kiro: an estimate).
                usage: ir.usage,
                terminal,
                upstream_model: reported_model.then_some(ir.model),
            },
        });
    };
    if observed.terminal != protocol::Terminal::Completed
        && observed.terminal != protocol::Terminal::Incomplete
    {
        return Err(failover::AttemptError::UpstreamTerminal {
            terminal: observed.terminal,
            codex_diagnostic: None,
        });
    }
    if observed.usage.is_none()
        && let Some(handle) = cursor
    {
        observed.usage = handle.settle().await;
    }
    if request.payload_log {
        tracing::debug!(target: PAYLOAD_TARGET, direction = "upstream_response", translated = false, body = %truncate_payload(&String::from_utf8_lossy(&body), body.len()));
    }
    Ok(RelayOutcome::Json {
        status,
        body,
        observed,
    })
}
/// A send the upstream accepted (2xx), still unread.
struct Sent {
    status: u16,
    upstream: Upstream,
    protocol: ProtocolId,
    /// Kiro only: the simulated cache read, settled once the attempt completes.
    cache_read: Option<prompt_cache::PendingRead>,
}

/// The accepted upstream, in the shape its protocol delivers it: one HTTP
/// response body for every protocol but Cursor, whose Run hands over the
/// downlink frames (and a report for the settlement) instead.
enum Upstream {
    Http(reqwest::Response),
    Cursor {
        run: Box<cursor_run::Run>,
        /// The bearer the Run opened with: the settlement reads the
        /// dashboard as the same account.
        bearer: std::sync::Arc<CursorBearer>,
    },
}
