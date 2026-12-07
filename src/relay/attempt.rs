//! One relay attempt: preparation, send, status validation and response handoff.

use super::dialects::{
    ChatFixups, fill_missing_reasoning, fill_missing_reasoning_pending, is_opencode_upstream,
    join_split_tool_call_turns, join_split_tool_call_turns_pending, opencode_headers,
};
use super::dispatch::RelayRequest;
use super::opencode_backpressure::{GoBackpressure, GoPermit};
use super::payload::{PAYLOAD_TARGET, truncate_payload};
use super::policy::service_tier_forced;
use super::vendor_auth::{
    cursor_auth_headers, cursor_requires_max_mode, opencode_auth_headers, wrap_antigravity_body,
    zcode_auth_headers,
};
use crate::upstream::cursor_tokens::CursorBearer;
use crate::upstream::zcode_tokens::ZcodeBearer;

use super::prepare::EFFORT_TARGET;
use super::prepare::{ClientIr, PreparedBody, WireTweaks, chat_dialect, prepare_translated};

use super::streaming::{CursorHandle, RelayOutcome, StreamPump};

use super::{PromptCache, ProtocolId};
use super::{failover, optional, prompt_cache};
use crate::capabilities;
use crate::credentials::KeyCredential;
use crate::openai_tier::OpenAiServiceTier;
use crate::protocol::{self, ProtocolError, TargetView};
use crate::translation;
use crate::translation::effort_dial::EffortDial;
use crate::translation::ir::Effort;
use crate::upstream::ProxySpec;
use crate::upstream::antigravity_tokens::AntigravityTokens;
use crate::upstream::cursor_run;
use crate::upstream::cursor_tokens::{CursorTokenError, CursorTokens};
use crate::upstream::cursor_usage::CursorUsage;
use crate::upstream::kiro_tokens::{self, KiroCallContext, KiroTokens};
use crate::upstream::openai_tokens::OpenaiTokens;
use crate::upstream::opencode_tokens::OpencodeTokens;
use crate::upstream::transport;
use crate::upstream::transport::Transport;
use crate::upstream::zcode_tokens::ZcodeTokens;
use serde_json::Value;
/// Execute one relay attempt (non-streaming and streaming share preparation and send; streaming only takes response headers).
pub(super) async fn attempt(
    ctx: &AttemptContext<'_>,
    target_model: &str,
    request: &RelayRequest,
    client_ir: &mut ClientIr,
    request_id: &str,
    deadline: std::time::Instant,
    fresh_connection: bool,
) -> Result<RelayOutcome, failover::AttemptError> {
    if !request.stream {
        attempt_json(
            ctx,
            target_model,
            request,
            client_ir,
            request_id,
            deadline,
            fresh_connection,
        )
        .await
    } else {
        attempt_stream(
            ctx,
            target_model,
            request,
            client_ir,
            request_id,
            deadline,
            fresh_connection,
        )
        .await
    }
}

/// Everything the Kiro token plane needs for one candidate: the key row (its
/// stored bundle seeds the manager and its id keys the per-key lock), the
/// gateway database (rereads and write-backs), the manager itself, and the
/// simulated prompt cache (KAS reports no cached-token split).
///
/// Bundled as one optional field so every non-Kiro candidate pays nothing for
/// it — and so the credential path reads as one thing at the construction site.
#[derive(Clone, Copy)]
pub(super) struct KiroDeps<'a> {
    pub(super) key: &'a crate::store::ProviderKeyRow,
    pub(super) pool: &'a sqlx::PgPool,
    pub(super) tokens: &'a KiroTokens,
    pub(super) prompt_cache: &'a PromptCache,
    /// The gateway key that called, when this candidate takes part in the
    /// simulated cache: a cached prefix is only ever read back by the caller
    /// that sent it. `None` disables the cache (in-process calls, or a model
    /// with no cache-read price, whose hit would bill as free input).
    pub(super) cache_caller_key_id: Option<i64>,
}

/// Everything the OpenCode token plane needs for one candidate: the key's id
/// (the cache and gate key), the gateway database (rereads and the CAS
/// write-back), and the manager itself.
///
/// Selected by the key's `auth_kind`, never by the upstream protocol: one
/// account serves chat, messages and responses. Bundled as one optional field so
/// a static candidate pays nothing for it.
#[derive(Clone, Copy)]
pub(super) struct OpencodeDeps<'a> {
    pub(super) tokens: &'a OpencodeTokens,
    pub(super) pool: &'a sqlx::PgPool,
    pub(super) key_id: i64,
}

/// Everything the OpenAI Codex token plane needs for one candidate: the key's
/// id (the cache and gate key), the gateway database (rereads and the CAS
/// write-back) and the manager itself.
///
/// Selected by the key's `auth_kind`, like [`OpencodeDeps`]. Bundled as one
/// optional field so a static candidate pays nothing for it.
#[derive(Clone, Copy)]
pub(super) struct OpenaiDeps<'a> {
    pub(super) tokens: &'a OpenaiTokens,
    pub(super) pool: &'a sqlx::PgPool,
    pub(super) key_id: i64,
}

#[derive(Clone, Copy)]
pub(super) struct WorkbuddyDeps<'a> {
    pub(super) tokens: &'a crate::upstream::WorkbuddyTokens,
    pub(super) pool: &'a sqlx::PgPool,
    pub(super) key_id: i64,
    pub(super) build: capabilities::Build,
}

#[derive(Clone, Copy)]
pub(super) struct AntigravityDeps<'a> {
    pub(super) tokens: &'a AntigravityTokens,
    pub(super) pool: &'a sqlx::PgPool,
    pub(super) key_id: i64,
}

/// Everything the Cursor credential plane needs for one candidate: the
/// manager, the gateway database (bundle rereads and write-back), the key's id
/// and the credential the row holds — a browser-login bundle, or a static API
/// key the manager exchanges for a bearer. Selected by the upstream protocol:
/// every Cursor Run authenticates through the manager, never with the row's
/// secret on the wire.
#[derive(Clone, Copy)]
pub(super) struct CursorDeps<'a> {
    pub(super) tokens: &'a CursorTokens,
    pub(super) pool: &'a sqlx::PgPool,
    pub(super) key_id: i64,
    pub(super) credential: &'a KeyCredential<'a>,
    /// The usage reconciler the settlement reads the dashboard with.
    pub(super) usage: &'a std::sync::Arc<CursorUsage>,
    pub(super) dns: crate::upstream::Dns,
    /// The account's egress proxy, parsed once at the request boundary.
    pub(super) proxy: Option<&'a ProxySpec>,
}

/// Everything the ZCode credential plane needs for one candidate: the shared
/// manager, the key row's id, and the credential the row holds. Selected by
/// `auth_kind`, so a static candidate pays nothing for it.
#[derive(Clone, Copy)]
pub(super) struct ZcodeDeps<'a> {
    pub(super) tokens: &'a ZcodeTokens,
    pub(super) pool: &'a sqlx::PgPool,
    pub(super) key_id: i64,
    pub(super) credential: &'a KeyCredential<'a>,
    pub(super) dns: crate::upstream::Dns,
    pub(super) proxy: Option<&'a ProxySpec>,
}

/// The unchanging surroundings of one dispatch attempt: transport, the chosen
/// upstream capability, credential material, the learned-refusal registry, the
/// vendor fixup fields this candidate's upstream must never see, and — for
/// OpenCode upstreams — the conversation seed computed once per dispatch.
/// Bundled so the attempt functions stay under clippy's argument ceiling.
pub(super) struct AttemptContext<'a> {
    pub(super) go: Option<GoDeps<'a>>,
    pub(super) transport: &'a Transport,
    pub(super) capability: &'a capabilities::Capability,
    pub(super) provider_name: &'a str,
    pub(super) base_url: &'a str,
    pub(super) credential: &'a crate::providers::AuthSchemeMaterial<'a>,
    pub(super) unfit: &'a optional::Unfit,
    pub(super) provider_id: i64,
    pub(super) dns: crate::upstream::Dns,
    /// This candidate's egress proxy, parsed once at the resolve boundary.
    /// Every account-level send (pooled, fresh, stream, bidi, token refresh)
    /// uses this same value; failover rebuilds the context for the next candidate.
    pub(super) proxy: Option<&'a ProxySpec>,
    pub(super) vendor_skip: &'a [&'static str],
    /// The conversation seed (the serialized first user message), computed once
    /// per dispatch; `None` when no OpenCode or Codex upstream is in play.
    /// OpenCode derives `x-opencode-session` from it, Codex its session headers.
    pub(super) session_seed: Option<&'a str>,
    pub(super) codex_version: &'a crate::upstream::codex_version::CodexClientVersion,
    /// This candidate's Chat-body adaptations (none for the common request).
    pub(super) fixups: ChatFixups,
    /// This candidate model's supported effort levels (ascending, named only);
    /// `None` = unconstrained.
    pub(super) supported_efforts: Option<&'a [Effort]>,
    /// The vendor-declared default level, used to repair names outside the
    /// closed vocabulary.
    pub(super) default_effort: Option<Effort>,
    /// The candidate model's declared context window. `None` = unknown, so the
    /// response decoder must omit usage rather than invent it.
    pub(super) context_window: Option<u64>,
    /// Route-configured speed tier (already validated by the candidate loop).
    pub(super) service_tier: OpenAiServiceTier,
    /// 路由层固定 effort 档位;`None` = 直连或 legacy 路由(快照 clamp)。
    pub(super) route_efforts: Option<&'a [Effort]>,
    /// 当前候选 (provider, model family) 的 effort 方言。
    pub(super) dial: EffortDial,
    /// Kiro only: this candidate's token plumbing. `None` for every non-Kiro
    /// protocol, which therefore never touches the token manager or PG.
    pub(super) kiro: Option<KiroDeps<'a>>,
    /// OpenCode account rows only: this candidate's bearer plumbing. `None` for
    /// every static key, so those never touch the token manager or PG.
    pub(super) opencode: Option<OpencodeDeps<'a>>,
    /// OpenAI Codex account rows only: this candidate's bearer plumbing. `None`
    /// for every static key. Its presence also selects the Codex body
    /// adaptation (forced `store`/`stream`, defaulted `instructions`).
    pub(super) openai: Option<OpenaiDeps<'a>>,
    /// WorkBuddy account rows only: this candidate's bearer plumbing.
    pub(super) workbuddy: Option<WorkbuddyDeps<'a>>,
    /// WorkBuddy provider build, present for both static and OAuth rows.
    pub(super) workbuddy_build: Option<capabilities::Build>,
    /// Static WorkBuddy key; OAuth candidates resolve their bearer in the manager.
    pub(super) workbuddy_key: Option<&'a str>,
    pub(super) antigravity: Option<AntigravityDeps<'a>>,
    /// Cursor upstreams only: this candidate's bearer plumbing.
    pub(super) cursor: Option<CursorDeps<'a>>,
    /// ZCode account rows only: this candidate's PAT/JWT plumbing. `None` on
    /// every static key, which keeps the ordinary auth scheme untouched.
    pub(super) zcode: Option<ZcodeDeps<'a>>,
}

#[derive(Clone, Copy)]
pub(super) struct GoDeps<'a> {
    pub(super) gate: &'a GoBackpressure,
    pub(super) quotas: &'a super::smart_cache::SmartCache,
    pub(super) key_id: i64,
    pub(super) start: &'a (dyn Fn() + Sync),
    pub(super) status: &'a std::sync::atomic::AtomicU16,
}

#[derive(Clone, Copy)]
pub(super) struct SendContext<'a> {
    request_id: &'a str,
    stream: bool,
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
pub(super) async fn send_attempt(
    ctx: &AttemptContext<'_>,
    target_model: &str,
    request: &RelayRequest,
    client_ir: &mut ClientIr,
    send: SendContext<'_>,
) -> Result<Sent, failover::AttemptError> {
    let SendContext {
        request_id,
        stream,
        deadline,
        fresh_connection,
    } = send;
    let AttemptContext {
        go,
        transport,
        capability,
        provider_name,
        base_url,
        credential,
        unfit,
        provider_id,
        dns,
        proxy,
        vendor_skip,
        session_seed,
        codex_version,
        fixups,
        supported_efforts,
        default_effort,
        // Only the response decoders read the window; the request path never needs it.
        context_window: _,
        route_efforts,
        dial,
        service_tier,
        kiro,
        opencode,
        openai,
        workbuddy,
        workbuddy_build,
        workbuddy_key,
        antigravity,
        cursor,
        zcode,
    } = *ctx;
    let codex_version = openai.map(|_| codex_version.current());
    // matches the client protocol, translation target otherwise.
    let protocol = capability.protocol;
    // A Cursor Run authenticates with a bearer the manager produced from the
    // row's credential (a login bundle refreshed under the key's gate, or an
    // API key exchanged once and cached); the row's own secret never goes on
    // the wire. A missing plumbing for a Cursor upstream is a wiring fault,
    // reported as a missing credential rather than sent unauthenticated.
    let cursor_bearer = match (protocol, cursor) {
        (ProtocolId::Cursor, Some(deps)) => Some(
            deps.tokens
                .resolve(deps.pool, deps.key_id, deps.credential, dns, proxy)
                .await
                .map_err(failover::AttemptError::CursorTokenError)?,
        ),
        (ProtocolId::Cursor, None) => {
            return Err(failover::AttemptError::CursorTokenError(
                CursorTokenError::Missing,
            ));
        }
        _ => None,
    };
    // A ZCode account authenticates with a PAT (paid plans) or with the ZCode
    // JWT (Start Plan). The row's own secret is NULL and never reaches the wire.
    let mut zcode_bearer = match zcode {
        Some(deps) => Some(
            deps.tokens
                .resolve(
                    deps.pool,
                    deps.key_id,
                    deps.credential,
                    deps.dns,
                    deps.proxy,
                )
                .await
                .map_err(failover::AttemptError::ZcodeTokenError)?,
        ),
        None => None,
    };
    // Kiro: one logical call per dispatch attempt (the reference's one
    // `execute()`). The invocation id and attempt counter live here, outside
    // the send/re-prepare loop, so an optional-field strip re-prepare advances
    // the attempt instead of presenting the upstream with an invocation it has
    // never seen. A failover to the next candidate enters this function again
    // and therefore starts a new logical call.
    let kas_call = (protocol == ProtocolId::Kiro).then(crate::kiro::KasCall::default);
    // Kiro's bearer rotates, so it is resolved per attempt. A still-fresh token
    // costs one lock acquisition and no I/O; a stale one refreshes under the
    // key's lock (single-flight) and persists the rotated bundle. The KAS
    // body's `profileArn` comes from the same live bundle, so a refresh that
    // moved the account identity is reflected before the body is prepared.
    let mut kiro_call: Option<KiroCallContext> = match (protocol, kiro) {
        (ProtocolId::Kiro, Some(deps)) => {
            // The manager pins the destination to the credential's own runtime
            // host before and after resolving it; fail closed on a mismatch.
            let call = deps
                .tokens
                .access_token_for_endpoint(deps.pool, deps.key, &capability.endpoint, dns, proxy)
                .await
                .map_err(failover::AttemptError::KiroTokenError)?;
            Some(call)
        }
        (ProtocolId::Kiro, None) => {
            return Err(failover::AttemptError::KiroTokenError(
                kiro_tokens::KiroTokenError::MissingCredential,
            ));
        }
        _ => None,
    };
    // The account identity the prepared body carries (updated if a 401 refresh
    // rotates it mid-attempt). Owned: the call context it came from is replaced
    // by the refresh, while the strip round still prepares from this copy.
    let mut kiro_profile_arn = kiro_call.as_ref().and_then(|call| call.profile_arn.clone());
    // An OpenCode account bearer rotates on the console's schedule, so it is
    // resolved per attempt: one cache lookup while the bundle is fresh, a
    // single-flight refresh otherwise. The row's own credential never carries it
    // (an `opencode_oauth` row's `api_key` is NULL).
    let mut opencode_bundle = match opencode {
        Some(deps) => Some(
            deps.tokens
                .resolve(deps.pool, deps.key_id, proxy)
                .await
                .map_err(failover::AttemptError::OpencodeTokenError)?,
        ),
        None => None,
    };
    // An OpenAI Codex account bearer is resolved per attempt the same way.
    let mut openai_bundle = match openai {
        Some(deps) => Some(
            deps.tokens
                .resolve(deps.pool, deps.key_id, proxy)
                .await
                .map_err(failover::AttemptError::OpenaiTokenError)?,
        ),
        None => None,
    };
    let mut workbuddy_bundle = match workbuddy {
        Some(deps) => Some(
            deps.tokens
                .resolve_with_build(deps.pool, deps.key_id, dns, deps.build, proxy)
                .await
                .map_err(failover::AttemptError::WorkbuddyTokenError)?,
        ),
        None => None,
    };
    let mut antigravity_bundle = match antigravity {
        Some(deps) => Some(
            deps.tokens
                .resolve(deps.pool, deps.key_id, proxy)
                .await
                .map_err(|_| {
                    failover::AttemptError::Protocol(ProtocolError::UpstreamAuthenticationFailed)
                })?,
        ),
        None => None,
    };
    if capability.protocol == ProtocolId::Gemini
        && capability.endpoint.contains("v1internal:")
        && antigravity_bundle
            .as_ref()
            .is_none_or(|bundle| bundle.project_id.trim().is_empty())
    {
        return Err(failover::AttemptError::Protocol(
            ProtocolError::UnsupportedApi,
        ));
    }
    let public_api = capabilities::openai::is_public_api(provider_name, base_url);
    let Some(forced) = service_tier_forced(service_tier, public_api, openai.is_some()) else {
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
        required: if openai.is_some() {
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
    // Per-candidate Chat-body adaptations:
    //   GLM: the client's inline images (passthrough) or the ones the emitter
    //   re-encodes (translated) arrive as data URIs, which GLM rejects. That
    //   strip is a pure string rewrite, so it rides the wire render
    //   (protocol::prepare's strip_images) and never copies the tree.
    //   DeepSeek: a calling assistant turn must be followed by its tool
    //   results, and a mixed reasoning history must be levelled. Both edits
    //   are structural, so they are detected read-only first and materialized
    //   as ONE owned copy only when either has real work; the edits then land
    //   in place.
    let mut adapted_body: Option<std::borrow::Cow<'_, Value>> = None;
    if fixups.deepseek_dialect
        && (join_split_tool_call_turns_pending(&request.body)
            || fill_missing_reasoning_pending(&request.body))
    {
        let body = adapted_body
            .get_or_insert(std::borrow::Cow::Borrowed(&request.body))
            .to_mut();
        join_split_tool_call_turns(body);
        fill_missing_reasoning(body);
    }
    // Passthrough carries the client's own wire shape — no IR to normalize.
    // Even without a snapshot, the dial is scrubbed against the closed
    // vocabulary: aliases become canonical names and unknown/off values are
    // repaired to the vendor's own markers, so a strict upstream never sees a
    // name it would 400 on. Plan read-only first and materialize one owned
    // copy only when a rewrite is due (same Cow discipline as the fixups).
    let mut clamp_note: Option<(String, String)> = None;
    if request.protocol == protocol {
        let current: &Value = adapted_body
            .as_ref()
            .map_or(&request.body, std::borrow::Cow::as_ref);
        let effort_target = translation::effort_clamp::EffortTarget {
            route: route_efforts,
            snapshot: supported_efforts.unwrap_or(&[]),
            default: default_effort.unwrap_or(Effort::Medium),
            dial,
        };
        let rewrites = translation::effort_clamp::plan(protocol, current, &effort_target);
        if !rewrites.is_empty() {
            let body = adapted_body
                .get_or_insert(std::borrow::Cow::Borrowed(&request.body))
                .to_mut();
            clamp_note = translation::effort_clamp::apply(body, &rewrites);
        }
    }
    if let Some((from, to)) = &clamp_note {
        tracing::info!(
            target: EFFORT_TARGET,
            model = target_model,
            provider_id,
            from,
            to,
            "effort normalized for upstream"
        );
    }
    let passthrough_body: &Value = adapted_body
        .as_ref()
        .map_or(&request.body, std::borrow::Cow::as_ref);
    // Kiro: the scope a simulated cache read is confined to (account, caller,
    // upstream model); `None` keeps every other attempt out of the cache.
    let prompt_scope = kiro.and_then(|deps| {
        deps.cache_caller_key_id
            .map(|caller_key_id| prompt_cache::Scope {
                account_key_id: deps.key.id,
                caller_key_id,
                model: target_model,
            })
    });
    // Only the first preparation digests the prompt: a re-prepare strips
    // optional fields or rotates the profile, neither of which is prompt, so it
    // passes no scope and skips the hashing.
    let mut prepare = |fields: &[&str],
                       profile_arn: Option<&str>,
                       prompt_scope: Option<prompt_cache::Scope<'_>>,
                       cursor_max_mode: bool| {
        if request.protocol == protocol {
            protocol::prepare(
                protocol,
                passthrough_body,
                &target,
                stream,
                fields,
                fixups.strip_glm_images,
                chat_dialect(
                    provider_name,
                    target_model,
                    passthrough_body,
                    workbuddy_build.is_some(),
                    protocol,
                ),
            )
            .map(|prepared| PreparedBody {
                prepared,
                prompt_prefix: None,
            })
        } else {
            prepare_translated(
                &request.body,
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
                    chat_dialect: chat_dialect(
                        provider_name,
                        target_model,
                        &request.body,
                        workbuddy_build.is_some(),
                        protocol,
                    ),
                    kiro_profile_arn: profile_arn,
                    prompt_scope,
                    cursor_max_mode,
                },
            )
        }
    };
    let PreparedBody {
        prepared,
        prompt_prefix,
    } = prepare(&skip, kiro_profile_arn.as_deref(), prompt_scope, false)
        .map_err(failover::AttemptError::Protocol)?;
    let mut prepared = wrap_antigravity_body(
        prepared,
        antigravity_bundle.as_deref(),
        request_id,
        target_model,
    )
    .map_err(failover::AttemptError::Protocol)?;
    // Cursor: two HTTP legs driven as one Run, with its own retry rules (no
    // optional-field strips — the body is protobuf the kernel wrote), so it
    // leaves the HTTP loop below.
    if let (Some(bearer), Some(deps)) = (cursor_bearer, cursor) {
        return send_cursor(
            transport,
            deps,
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
    // OpenCode's gateway (Zen or Go) refuses requests that name no conversation
    // (400 MissingSessionID), so its header family rides beside the credential.
    // The session seed derives from the first user message — top-level field
    // strips never move it — and was computed once per dispatch.
    // Kiro's Authorization is the call-context bearer; the row's own credential
    // (the static-scheme placeholder, or a secret an operator typed on a Kiro
    // row) never goes upstream. The same holds for an OpenCode account row, whose
    // bearer is the resolved bundle's access token.
    let mut headers = if let Some(bearer) = zcode_bearer.as_deref() {
        zcode_auth_headers(bearer)
    } else if let Some(bundle) = antigravity_bundle.as_deref() {
        vec![
            ("authorization", format!("Bearer {}", bundle.access_token)),
            ("x-goog-user-project", bundle.project_id.clone()),
        ]
    } else if let Some(build) = workbuddy_build {
        match (workbuddy_bundle.as_deref(), workbuddy_key) {
            (Some(bundle), _) => capabilities::workbuddy_headers(
                build,
                capabilities::WorkbuddyCredential::Account {
                    access_token: &bundle.access_token,
                    uid: &bundle.uid,
                    domain: bundle.domain.as_deref(),
                },
                session_seed,
            ),
            (None, Some(key)) => capabilities::workbuddy_headers(
                build,
                capabilities::WorkbuddyCredential::Key(key),
                session_seed,
            ),
            (None, None) => credential.headers(),
        }
    } else {
        match (&kiro_call, &opencode_bundle, &openai_bundle) {
            (_, _, Some(bundle)) => {
                let version = codex_version.as_ref().map_or(
                    crate::upstream::codex_version::FALLBACK_VERSION,
                    AsRef::as_ref,
                );
                capabilities::codex::headers(bundle, session_seed, version)
            }
            (_, Some(bundle), None) => opencode_auth_headers(bundle),
            (Some(call), None, None) => {
                vec![("authorization", format!("Bearer {}", call.bearer()))]
            }
            (None, None, None) => credential.headers(),
        }
    };
    if let Some(seed) = session_seed
        && is_opencode_upstream(&capability.endpoint)
    {
        headers.extend(opencode_headers(seed));
    }
    let query_pairs = if antigravity_bundle.is_some()
        || kiro_call.is_some()
        || opencode_bundle.is_some()
        || openai_bundle.is_some()
        || workbuddy_build.is_some()
        || zcode_bearer.is_some()
    {
        Vec::new()
    } else {
        credential.query_pairs()
    };

    let mut rounds = 0u32;
    let mut kiro_retried = false;
    let mut opencode_retried = false;
    let mut openai_retried = false;
    let mut workbuddy_retried = false;
    let mut antigravity_retried = false;
    let mut zcode_retried = false;
    let mut use_fresh_connection = fresh_connection;
    loop {
        let fresh = use_fresh_connection;
        use_fresh_connection = false;
        let before_send = || {
            let permit = go
                .map(|deps| {
                    deps.gate
                        .try_acquire(deps.key_id, target_model, jiff::Timestamp::now())
                })
                .transpose()
                .map_err(|denial| {
                    go_admission_error(
                        denial,
                        go.map_or(0, |deps| {
                            deps.status.load(std::sync::atomic::Ordering::Relaxed)
                        }),
                    )
                })?;
            if let Some(deps) = go {
                (deps.start)();
            }
            Ok::<_, failover::AttemptError>(permit)
        };
        let (response, permit) = transport
            .send_with_headers_mode(
                &prepared,
                dns,
                &headers,
                &query_pairs,
                deadline,
                transport::SendOptions {
                    proxy,
                    mode: if fresh {
                        transport::ClientMode::Fresh
                    } else {
                        transport::ClientMode::Pooled
                    },
                    before_send,
                },
            )
            .await?;
        let status = response.status().as_u16();
        if let Some(deps) = go {
            deps.status
                .store(status, std::sync::atomic::Ordering::Relaxed);
        }
        // Only 2xx is a success. Redirects are never followed (the credential
        // must not reach another authority), so a 3xx is a failed attempt too.
        if (200..300).contains(&status) {
            // The vendor accepted this prompt; the cache is read and written
            // only once the attempt completes (the caller settles it).
            let cache_read = match (kiro, prompt_prefix) {
                (Some(deps), Some(prefix)) => {
                    Some(prompt_cache::PendingRead::new(deps.prompt_cache, prefix))
                }
                _ => None,
            };
            return Ok(Sent {
                status,
                upstream: Upstream::Http(response),
                protocol,
                cache_read,
                go_permit: permit,
            });
        }
        if !antigravity_retried
            && status == 401
            && let Some(deps) = antigravity
            && let Some(_presented) = antigravity_bundle.as_deref()
        {
            antigravity_retried = true;
            deps.tokens.forget(deps.key_id);
            let bundle = deps
                .tokens
                .resolve(deps.pool, deps.key_id, proxy)
                .await
                .map_err(|_| {
                    failover::AttemptError::Protocol(ProtocolError::UpstreamAuthenticationFailed)
                })?;
            headers = vec![
                ("authorization", format!("Bearer {}", bundle.access_token)),
                ("x-goog-user-project", bundle.project_id.clone()),
            ];
            antigravity_bundle = Some(bundle);
            continue;
        }
        // Capture the vendor's error body (bounded, best-effort: an unreadable body
        // still yields the Status error, just without evidence) so the relay can
        // classify the failure and the attempt log shows the vendor's own words.
        let response_headers = response.headers().clone();
        let mut rejection = if status == 429
            && let Some(mut permit) = permit
        {
            let now = jiff::Timestamp::now();
            let fallback = classify_go_response(base_url, &response_headers, &[], &[], now);
            permit.observe_429(fallback, now);
            Some((permit, fallback, now))
        } else {
            None
        };
        // A slow error body must not keep an observed 429 unpublished for the
        // full generation budget. Fall back to the conservative service scope.
        let error_deadline = if rejection.is_some() {
            deadline.min(std::time::Instant::now() + std::time::Duration::from_secs(1))
        } else {
            deadline
        };
        let body = transport
            .read_body(response, transport::MAX_ERROR_BODY, error_deadline)
            .await
            .unwrap_or_default();
        if let (Some(deps), Some((permit, fallback, observed_at))) = (go, rejection.take()) {
            let now = jiff::Timestamp::now();
            let mut facts = deps.quotas.with_snapshots(|quotas| {
                classify_go_response(
                    base_url,
                    &response_headers,
                    &body,
                    quotas
                        .get(&deps.key_id)
                        .map_or(&[], |q| q.windows.as_slice()),
                    observed_at,
                )
            });
            facts.retry_at = facts.retry_at.max(fallback.retry_at);
            facts.reset_at = facts.reset_at.max(fallback.reset_at);
            return Err(failover::AttemptError::Go429(permit.reject(facts, now)));
        }
        // WorkBuddy licences exactly one forced refresh after a 401, but only
        // when the rejected bearer is still the one this attempt presented.
        if !workbuddy_retried
            && status == 401
            && let Some(deps) = workbuddy
            && let Some(presented) = workbuddy_bundle.as_deref()
        {
            workbuddy_retried = true;
            let bundle = deps
                .tokens
                .resolve_forced_with_build(
                    deps.pool,
                    deps.key_id,
                    &presented.access_token,
                    dns,
                    deps.build,
                    proxy,
                )
                .await
                .map_err(failover::AttemptError::WorkbuddyTokenError)?;
            headers = capabilities::workbuddy_headers(
                deps.build,
                capabilities::WorkbuddyCredential::Account {
                    access_token: &bundle.access_token,
                    uid: &bundle.uid,
                    domain: bundle.domain.as_deref(),
                },
                session_seed,
            );
            workbuddy_bundle = Some(bundle);
            tracing::warn!(
                key_id = deps.key_id,
                status,
                "WorkBuddy rejected the bearer; refreshed once, resending the same call"
            );
            continue;
        }
        // OpenCode: the gateway's own 401 licences exactly one refresh-and-resend
        // of this same call. The wire body carries no bearer, so only the headers
        // are rebuilt — same request, one attempt later. Concurrent requests that
        // presented the same stale bearer de-duplicate on the key's gate, and a
        // 401 raised after another request already rotated the bundle adopts that
        // bundle instead of rotating it a second time.
        if !opencode_retried
            && status == 401
            && let Some(deps) = opencode
            && let Some(presented) = opencode_bundle.as_deref()
        {
            opencode_retried = true;
            let bundle = deps
                .tokens
                .resolve_forced(deps.pool, deps.key_id, &presented.access_token, proxy)
                .await
                .map_err(failover::AttemptError::OpencodeTokenError)?;
            headers = opencode_auth_headers(&bundle);
            if let Some(seed) = session_seed {
                headers.extend(opencode_headers(seed));
            }
            opencode_bundle = Some(bundle);
            tracing::warn!(
                key_id = deps.key_id,
                status,
                "OpenCode rejected the bearer; refreshed once, resending the same call"
            );
            continue;
        }
        // OpenAI Codex: same contract as OpenCode above, one refresh-and-resend
        // after a 401.
        if !openai_retried
            && status == 401
            && let Some(deps) = openai
            && let Some(presented) = openai_bundle.as_deref()
        {
            openai_retried = true;
            let bundle = deps
                .tokens
                .resolve_forced(deps.pool, deps.key_id, &presented.access_token, proxy)
                .await
                .map_err(failover::AttemptError::OpenaiTokenError)?;
            let version = codex_version.as_ref().map_or(
                crate::upstream::codex_version::FALLBACK_VERSION,
                AsRef::as_ref,
            );
            headers = capabilities::codex::headers(&bundle, session_seed, version);
            openai_bundle = Some(bundle);
            tracing::warn!(
                key_id = deps.key_id,
                status,
                "Codex backend rejected the bearer; refreshed once, resending the same call"
            );
            continue;
        }
        // ZCode: one refresh-and-resend after the vendor refuses the PAT.
        // Concurrent 401s presenting the same token share the key's gate.
        if !zcode_retried
            && status == 401
            && let Some(deps) = zcode
            && let Some(presented) = zcode_bearer.as_deref()
        {
            zcode_retried = true;
            let bearer = deps
                .tokens
                .resolve_forced(
                    deps.pool,
                    deps.key_id,
                    deps.credential,
                    presented.token(),
                    deps.dns,
                    deps.proxy,
                )
                .await
                .map_err(failover::AttemptError::ZcodeTokenError)?;
            headers = zcode_auth_headers(&bearer);
            zcode_bearer = Some(bearer);
            tracing::warn!(
                key_id = deps.key_id,
                status,
                "ZCode rejected the bearer; refreshed once, resending the same call"
            );
            continue;
        }
        // Kiro: the runtime's own invalidation signal licenses exactly one
        // refresh-and-resend of this SAME invocation (same invocation id, the
        // wire re-prepared with the refreshed identity, attempt advanced).
        // Any other 401/403 — or a second rejection
        // after the refresh — falls through to the ordinary failure path.
        if !kiro_retried
            && kiro_tokens::bearer_token_invalid(status, &body)
            && let (Some(deps), Some(call)) = (kiro, &kiro_call)
        {
            kiro_retried = true;
            // Concurrent requests that presented the same stale bearer
            // de-duplicate in the manager: one CreateToken, everyone reuses.
            let recovered = deps
                .tokens
                .recover_invalidated_for_endpoint(
                    deps.pool,
                    deps.key,
                    &capability.endpoint,
                    call.bearer(),
                    dns,
                    proxy,
                )
                .await
                .map_err(failover::AttemptError::KiroTokenError)?;
            kiro_profile_arn = recovered.profile_arn.clone();
            headers = vec![("authorization", format!("Bearer {}", recovered.bearer()))];
            kiro_call = Some(recovered);
            // Cold path, at most once per attempt: rebuild the wire through the
            // one preparation path. The refresh may have moved the account
            // identity (`profileArn`), and `prepare` advances the shared
            // `KasCall` itself, so the retry headers are replaced wholesale —
            // same invocation id, one attempt later — with no second writer.
            prepared = prepare(&skip, kiro_profile_arn.as_deref(), None, false)
                .map_err(failover::AttemptError::Protocol)?
                .prepared;
            tracing::warn!(
                key_id = deps.key.id,
                status,
                "Kiro runtime rejected the bearer; refreshed once, resending the same call"
            );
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
                }) = prepare(&skip, kiro_profile_arn.as_deref(), None, false)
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
                    prepared = wrap_antigravity_body(
                        retried,
                        antigravity_bundle.as_deref(),
                        request_id,
                        target_model,
                    )
                    .map_err(failover::AttemptError::Protocol)?;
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
                }) = prepare(&skip, kiro_profile_arn.as_deref(), None, false)
                {
                    tracing::info!(
                        provider_id,
                        protocol = protocol.as_str(),
                        "upstream refused JSON output mode; dropped response_format, retrying"
                    );
                    prepared = wrap_antigravity_body(
                        retried,
                        antigravity_bundle.as_deref(),
                        request_id,
                        target_model,
                    )
                    .map_err(failover::AttemptError::Protocol)?;
                    rounds += 1;
                    continue;
                }
            }
        }
        // A vendor error body can echo the credential it just rejected; excise it
        // before the body becomes the attempt's error — that error is what the
        // caller reads, what the attempt log prints, and what the request row keeps.
        let account_token = opencode_bundle
            .as_deref()
            .map(|bundle| bundle.access_token.as_str())
            .or_else(|| {
                openai_bundle
                    .as_deref()
                    .map(|bundle| bundle.access_token.as_str())
            })
            .or_else(|| {
                workbuddy_bundle
                    .as_deref()
                    .map(|bundle| bundle.access_token.as_str())
            })
            .or_else(|| {
                antigravity_bundle
                    .as_deref()
                    .map(|bundle| bundle.access_token.as_str())
            })
            .or_else(|| zcode_bearer.as_deref().map(ZcodeBearer::token));
        let redacted = match (&kiro_call, account_token) {
            (_, Some(token)) => crate::providers::AuthSchemeMaterial::new(
                crate::providers::AuthScheme::Bearer,
                token,
            )
            .redact(&body),
            (Some(call), None) => crate::providers::AuthSchemeMaterial::new(
                crate::providers::AuthScheme::Bearer,
                call.bearer(),
            )
            .redact(&body),
            (None, None) => credential.redact(&body),
        };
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

fn go_admission_error(
    denial: super::opencode_backpressure::GoDenied,
    status: u16,
) -> failover::AttemptError {
    if status == 0 {
        failover::AttemptError::GoBlocked(denial)
    } else {
        failover::AttemptError::GoRetryBlocked { denial, status }
    }
}

fn classify_go_response(
    base_url: &str,
    headers: &reqwest::header::HeaderMap,
    body: &[u8],
    windows: &[crate::quota::QuotaWindow],
    now: jiff::Timestamp,
) -> crate::opencode::Go429 {
    let retry = headers.get("retry-after").and_then(|v| v.to_str().ok());
    let mut facts = crate::opencode::classify_go_429(
        base_url, 429, body, retry, None, windows, now,
    )
    .unwrap_or(crate::opencode::Go429 {
        scope: crate::opencode::Go429Scope::Service,
        retry_at: None,
        reset_at: None,
    });
    for (name, value) in headers {
        if name.as_str().contains("reset")
            && name.as_str().contains("ratelimit")
            && let Ok(raw) = value.to_str()
            && let Some(header) =
                crate::opencode::classify_go_429(base_url, 429, &[], None, Some(raw), &[], now)
        {
            facts.reset_at = facts.reset_at.max(header.reset_at);
        }
    }
    facts
}

/// The Cursor leg of [`send_attempt`]: open the Run and apply the two retries
/// the reference allows — one refresh-and-resend after Cursor rejects the
/// bearer (401, either as the downlink's status or as the Run's first frame),
/// and one re-prepare with Max Mode when the model demands it. Every other
/// refusal is the attempt's error, with the bearer excised from Cursor's words.
pub(super) async fn send_cursor(
    transport: &Transport,
    deps: CursorDeps<'_>,
    mut bearer: std::sync::Arc<CursorBearer>,
    mut prepared: protocol::Prepared,
    mut reprepare: impl FnMut(bool) -> Result<protocol::Prepared, failover::AttemptError>,
    deadline: std::time::Instant,
) -> Result<Sent, failover::AttemptError> {
    let mut headers = cursor_auth_headers(&bearer);
    let mut refreshed = false;
    let mut max_mode = false;
    loop {
        let error = match cursor_run::open(
            transport, deps.dns, deps.proxy, &prepared, &headers, deadline,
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
                    go_permit: None,
                });
            }
            Err(error) => error,
        };
        let transport::TransportError::Status { status, body, .. } = &error else {
            return Err(failover::AttemptError::Transport(error));
        };
        if !refreshed && *status == 401 {
            refreshed = true;
            bearer = deps
                .tokens
                .resolve_forced(
                    deps.pool,
                    deps.key_id,
                    deps.credential,
                    bearer.access_token(),
                    deps.dns,
                    deps.proxy,
                )
                .await
                .map_err(failover::AttemptError::CursorTokenError)?;
            headers = cursor_auth_headers(&bearer);
            tracing::warn!(
                key_id = deps.key_id,
                "Cursor rejected the bearer; refreshed once, opening the Run again"
            );
            continue;
        }
        if !max_mode && cursor_requires_max_mode(body) {
            max_mode = true;
            prepared = reprepare(true)?;
            tracing::info!(
                key_id = deps.key_id,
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
pub(super) async fn attempt_stream(
    ctx: &AttemptContext<'_>,
    target_model: &str,
    request: &RelayRequest,
    client_ir: &mut ClientIr,
    request_id: &str,
    deadline: std::time::Instant,
    fresh_connection: bool,
) -> Result<RelayOutcome, failover::AttemptError> {
    let Sent {
        status,
        upstream,
        protocol,
        cache_read,
        go_permit,
    } = send_attempt(
        ctx,
        target_model,
        request,
        client_ir,
        SendContext {
            request_id,
            stream: true,
            deadline,
            fresh_connection,
        },
    )
    .await?;
    let (reader, cursor) = match upstream {
        Upstream::Http(response) => (ctx.transport.stream(response, deadline, protocol), None),
        // The Run's driver already split the downlink into frames; the reader
        // takes them with the same idle/total bounds as an HTTP body.
        Upstream::Cursor { run, bearer } => {
            let cursor_run::Run { frames, report, .. } = *run;
            (
                ctx.transport.stream_frames(frames, deadline),
                cursor_handle(ctx, report, bearer),
            )
        }
    };
    let reader = Box::new(reader);

    let pump = if request.protocol == protocol {
        StreamPump::PassThrough {
            decoder: protocol::Decoder::new(protocol, ctx.context_window),
            cloudcode: ctx.antigravity.is_some(),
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
            context_window: ctx.context_window,
            cache_read,
            cloudcode: ctx.antigravity.is_some(),
        }
    };
    Ok(RelayOutcome::Stream {
        status,
        reader,
        pump,
        cursor,
        go_permit,
    })
}

/// The settlement handle of a Cursor Run, from the attempt's plumbing.
pub(super) fn cursor_handle(
    ctx: &AttemptContext<'_>,
    report: tokio::sync::oneshot::Receiver<cursor_run::RunReport>,
    bearer: std::sync::Arc<CursorBearer>,
) -> Option<CursorHandle> {
    let deps = ctx.cursor?;
    Some(CursorHandle {
        report,
        bearer,
        usage: std::sync::Arc::clone(deps.usage),
        key_id: deps.key_id,
        dns: deps.dns,
    })
}

/// Execute one relay attempt (non-streaming). Same protocol passes through; cross-protocol translates.
pub(super) async fn attempt_json(
    ctx: &AttemptContext<'_>,
    target_model: &str,
    request: &RelayRequest,
    client_ir: &mut ClientIr,
    request_id: &str,
    deadline: std::time::Instant,
    fresh_connection: bool,
) -> Result<RelayOutcome, failover::AttemptError> {
    let Sent {
        status,
        upstream,
        protocol,
        cache_read,
        go_permit,
    } = send_attempt(
        ctx,
        target_model,
        request,
        client_ir,
        SendContext {
            request_id,
            stream: false,
            deadline,
            fresh_connection,
        },
    )
    .await?;
    let limit = ctx.transport.limits().max_json_bytes;
    let (mut body, cursor) = match upstream {
        Upstream::Http(response) => (
            ctx.transport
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
            (body, cursor_handle(ctx, run.report, bearer))
        }
    };

    if ctx.antigravity.is_some() {
        body = crate::antigravity::wire::unwrap_response(&body)
            .map_err(failover::AttemptError::Protocol)?;
    }
    let mut observed = if request.protocol == protocol {
        // Passthrough: observe per the target protocol.
        protocol::parse_json(protocol, &body, ctx.context_window)
            .map_err(failover::AttemptError::Protocol)?
    } else {
        // Translation: upstream response → IR → source-protocol shape.
        let upstream_dialect =
            translation::dialect(protocol).map_err(failover::AttemptError::Protocol)?;
        let source_dialect =
            translation::dialect(request.protocol).map_err(failover::AttemptError::Protocol)?;
        let mut ir = (upstream_dialect.response_to_ir)(&body, ctx.context_window)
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
            go_permit,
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
        go_permit,
    })
}
/// A send the upstream accepted (2xx), still unread.
pub(super) struct Sent {
    go_permit: Option<GoPermit>,
    status: u16,
    upstream: Upstream,
    protocol: ProtocolId,
    /// Kiro only: the simulated cache read, settled once the attempt completes.
    cache_read: Option<prompt_cache::PendingRead>,
}

/// The accepted upstream, in the shape its protocol delivers it: one HTTP
/// response body for every protocol but Cursor, whose Run hands over the
/// downlink frames (and a report for the settlement) instead.
pub(super) enum Upstream {
    Http(reqwest::Response),
    Cursor {
        run: Box<cursor_run::Run>,
        /// The bearer the Run opened with: the settlement reads the
        /// dashboard as the same account.
        bearer: std::sync::Arc<CursorBearer>,
    },
}
