//! Resolve, inject, refresh and redact the credential presented on one attempt.

#[cfg(test)]
mod tests;

use std::sync::Arc;

use super::ProtocolId;
use super::attempt::AttemptContext;
use super::dialects;
use super::failover::AttemptError;
use crate::capabilities::{self, Build, WorkbuddyCredential};
use crate::credentials::KeyCredential;
use crate::openai::OpenaiOAuth;
use crate::opencode::OpencodeOAuth;
use crate::providers::{AuthScheme, AuthSchemeMaterial};
use crate::upstream::codex_version::CodexClientVersionValue;
use crate::upstream::cursor_tokens::CursorBearer;
use crate::upstream::kiro_tokens::{self, KiroCallContext};
use crate::upstream::zcode_tokens::ZcodeBearer;
use crate::workbuddy::WorkbuddyOAuth;

/// Independent inputs for native identity and client header forwarding.
#[derive(Clone, Copy)]
pub(super) struct ModelSession<'a> {
    pub(super) body_seed: Option<&'a str>,
    pub(super) explicit_key: Option<&'a str>,
    pub(super) forwarded: Option<&'a str>,
}

/// Only the credential actually presented on this attempt can be refreshed
/// or used to scrub an error. Token managers check that same token under the
/// account gate before rotating, so concurrent rejections share a refresh.
pub(super) enum Auth<'a> {
    Static(AuthSchemeMaterial<'a>),
    Kiro(KiroCallContext),
    Opencode(Arc<OpencodeOAuth>),
    Codex(Arc<OpenaiOAuth>, CodexClientVersionValue),
    Workbuddy(Build, Arc<WorkbuddyOAuth>),
    WorkbuddyKey(Build, &'a str),
    Cursor(&'a KeyCredential<'a>, Arc<CursorBearer>),
    Zcode(&'a KeyCredential<'a>, Arc<ZcodeBearer>),
}

impl<'a> Auth<'a> {
    pub(super) async fn resolve(ctx: &'a AttemptContext<'_>) -> Result<Self, AttemptError> {
        let deps = ctx.deps;
        let key = &ctx.candidate.key;
        let dns = ctx.candidate.provider.dns;
        let proxy = ctx.proxy.as_ref();
        if let Some(credential) = &ctx.exchange {
            if ctx.capability.protocol == ProtocolId::Cursor {
                let bearer = deps
                    .cursor_tokens
                    .resolve(&deps.pool, key.id, credential, dns, proxy)
                    .await
                    .map_err(AttemptError::CursorTokenError)?;
                return Ok(Self::Cursor(credential, bearer));
            }
            let bearer = deps
                .zcode_tokens
                .resolve(&deps.pool, key.id, credential, dns, proxy)
                .await
                .map_err(AttemptError::ZcodeTokenError)?;
            return Ok(Self::Zcode(credential, bearer));
        }
        if ctx.capability.protocol == ProtocolId::Kiro {
            let call = deps
                .kiro_tokens
                .access_token_for_endpoint(&deps.pool, key, &ctx.capability.endpoint, dns, proxy)
                .await
                .map_err(AttemptError::KiroTokenError)?;
            return Ok(Self::Kiro(call));
        }
        if let Some(build) = ctx.workbuddy_build {
            if key.auth_kind != "workbuddy_oauth" {
                return Ok(Self::WorkbuddyKey(build, ctx.candidate.credential()));
            }
            let bundle = deps
                .workbuddy_tokens
                .resolve_with_build(&deps.pool, key.id, dns, build, proxy)
                .await
                .map_err(AttemptError::WorkbuddyTokenError)?;
            return Ok(Self::Workbuddy(build, bundle));
        }
        if ctx.codex() {
            let version = deps.codex_version.current();
            let bundle = deps
                .openai_tokens
                .resolve(&deps.pool, key.id, proxy)
                .await
                .map_err(AttemptError::OpenaiTokenError)?;
            return Ok(Self::Codex(bundle, version));
        }
        if key.auth_kind == "opencode_oauth" {
            let bundle = deps
                .opencode_tokens
                .resolve(&deps.pool, key.id, proxy)
                .await
                .map_err(AttemptError::OpencodeTokenError)?;
            return Ok(Self::Opencode(bundle));
        }
        Ok(Self::Static(AuthSchemeMaterial::new(
            ctx.capability.auth_scheme,
            ctx.candidate.credential(),
        )))
    }

    pub(super) fn profile_arn(&self) -> Option<&str> {
        match self {
            Self::Kiro(call) => call.profile_arn.as_deref(),
            _ => None,
        }
    }

    pub(super) fn query_pairs(&self) -> Vec<(&'static str, String)> {
        match self {
            Self::Static(key) => key.query_pairs(),
            _ => Vec::new(),
        }
    }

    pub(super) fn headers(
        &self,
        endpoint: &str,
        session: ModelSession<'_>,
    ) -> Vec<(&'static str, String)> {
        let seed = session.body_seed;
        let mut headers = match self {
            Self::Static(key) => key.headers(),
            Self::Kiro(call) => vec![("authorization", format!("Bearer {}", call.bearer()))],
            Self::Codex(bundle, version) => capabilities::codex::headers(
                bundle,
                session.explicit_key.or(seed),
                version.as_ref(),
            ),
            Self::Opencode(bundle) => opencode_auth_headers(bundle),
            Self::Workbuddy(build, bundle) => capabilities::workbuddy_headers(
                *build,
                WorkbuddyCredential::Account {
                    access_token: &bundle.access_token,
                    uid: &bundle.uid,
                    domain: bundle.domain.as_deref(),
                },
                seed,
            ),
            Self::WorkbuddyKey(build, key) => {
                capabilities::workbuddy_headers(*build, WorkbuddyCredential::Key(key), seed)
            }
            Self::Zcode(_, bearer) => zcode_auth_headers(bearer),
            Self::Cursor(_, bearer) => {
                return cursor_headers(bearer.access_token(), bearer.team_id(), session.forwarded);
            }
        };
        if let Some(seed) = seed
            && dialects::is_opencode_upstream(endpoint)
        {
            headers.extend(dialects::opencode_headers(seed));
        }
        with_session_header(headers, session.forwarded)
    }

    pub(super) fn redact(&self, body: &[u8]) -> Option<Vec<u8>> {
        let token = match self {
            Self::Static(key) => return key.redact(body),
            Self::Kiro(call) => call.bearer(),
            Self::Codex(bundle, _) => &bundle.access_token,
            Self::Opencode(bundle) => &bundle.access_token,
            Self::Workbuddy(_, bundle) => &bundle.access_token,
            Self::WorkbuddyKey(_, key) => *key,
            Self::Zcode(_, bearer) => bearer.token(),
            Self::Cursor(_, bearer) => bearer.access_token(),
        };
        AuthSchemeMaterial::new(AuthScheme::Bearer, token).redact(body)
    }

    pub(super) async fn refresh(
        &mut self,
        ctx: &AttemptContext<'_>,
        status: Option<u16>,
        body: &[u8],
        body_len: usize,
    ) -> Result<bool, AttemptError> {
        let deps = ctx.deps;
        let key = &ctx.candidate.key;
        let dns = ctx.candidate.provider.dns;
        let proxy = ctx.proxy.as_ref();
        match self {
            Self::Opencode(bundle) if status == Some(401) => {
                *bundle = deps
                    .opencode_tokens
                    .resolve_forced(&deps.pool, key.id, &bundle.access_token, proxy)
                    .await
                    .map_err(AttemptError::OpencodeTokenError)?;
            }
            Self::Codex(bundle, _) if status == Some(401) => {
                *bundle = deps
                    .openai_tokens
                    .resolve_forced(&deps.pool, key.id, &bundle.access_token, proxy)
                    .await
                    .map_err(AttemptError::OpenaiTokenError)?;
            }
            Self::Zcode(credential, bearer) if status == Some(401) => {
                *bearer = deps
                    .zcode_tokens
                    .resolve_forced(&deps.pool, key.id, credential, bearer.token(), dns, proxy)
                    .await
                    .map_err(AttemptError::ZcodeTokenError)?;
            }
            Self::Kiro(call)
                if status.is_some_and(|code| kiro_tokens::bearer_token_invalid(code, body)) =>
            {
                *call = deps
                    .kiro_tokens
                    .recover_invalidated_for_endpoint(
                        &deps.pool,
                        key,
                        &ctx.capability.endpoint,
                        call.bearer(),
                        dns,
                        proxy,
                    )
                    .await
                    .map_err(AttemptError::KiroTokenError)?;
            }
            Self::Workbuddy(build, bundle) => {
                // The edge can reset oversized uploads instead of returning 550.
                // Only an independent billing refusal licenses either recovery.
                const WORKBUDDY_EDGE_READS: usize = 2 * 1024 * 1024;
                let check_billing =
                    status == Some(550) || (status.is_none() && body_len > WORKBUDDY_EDGE_READS);
                if !(status == Some(401)
                    || check_billing
                        && deps
                            .workbuddy_tokens
                            .billing_refused(bundle, *build, dns, proxy)
                            .await)
                {
                    return Ok(false);
                }
                *bundle = deps
                    .workbuddy_tokens
                    .resolve_forced_with_build(
                        &deps.pool,
                        key.id,
                        &bundle.access_token,
                        dns,
                        *build,
                        proxy,
                    )
                    .await
                    .map_err(AttemptError::WorkbuddyTokenError)?;
            }
            _ => return Ok(false),
        }
        tracing::warn!(
            key_id = key.id,
            status,
            provider = ctx.candidate.provider.name.as_str(),
            "upstream rejected credential; refreshed once, resending the same call"
        );
        Ok(true)
    }
}

fn with_session_header(
    mut headers: Vec<(&'static str, String)>,
    session: Option<&str>,
) -> Vec<(&'static str, String)> {
    if let Some(id) = session {
        headers.push(("x-session-id", id.to_owned()));
    }
    headers
}

/// One collection for all legs of a Cursor Run, built again after bearer refresh.
pub(super) fn cursor_headers(
    token: &str,
    team_id: Option<&str>,
    session: Option<&str>,
) -> Vec<(&'static str, String)> {
    let mut headers = vec![("authorization", format!("Bearer {token}"))];
    if let Some(team_id) = team_id {
        headers.push(("x-cursor-team-id", team_id.to_owned()));
    }
    with_session_header(headers, session)
}

/// The ZCode model request's auth headers: a PAT for paid plans or the ZCode
/// JWT for Start Plan, plus the BigModel team scope only on that family's team
/// requests. Z.ai teams and personal accounts carry no organization headers.
pub(super) fn zcode_auth_headers(bearer: &ZcodeBearer) -> Vec<(&'static str, String)> {
    let mut headers = vec![("authorization", format!("Bearer {}", bearer.token()))];
    if let Some((organization, project)) = bearer.bigmodel_team_scope() {
        headers.push(("bigmodel-organization", organization.to_owned()));
        headers.push(("bigmodel-project", project.to_owned()));
    }
    headers
}

/// Whether Cursor refused the Run because the model needs Max Mode (the
/// reference retries once with the flag set).
pub(super) fn cursor_requires_max_mode(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(body).to_ascii_lowercase();
    [
        "max mode required",
        "max_mode_required",
        "max mode_required",
        "max_mode required",
    ]
    .iter()
    .any(|needle| text.contains(needle))
        || text.contains("requires max mode")
}

/// The OpenCode account's auth headers: the resolved bearer plus, for an
/// organization-scoped login, the workspace the console bound the token to.
///
/// Built here rather than through [`crate::providers::AuthSchemeMaterial`]
/// because the material is a rotating bundle, not the row's static credential;
/// every other header on the request is unaffected.
pub(super) fn opencode_auth_headers(bundle: &OpencodeOAuth) -> Vec<(&'static str, String)> {
    let mut headers = vec![("authorization", format!("Bearer {}", bundle.access_token))];
    if let Some(org_id) = bundle.org_id.as_deref() {
        headers.push(("x-opencode-org-id", org_id.to_owned()));
    }
    headers
}
