//! Vendor account login flows assembled by [`super::Admin`].
//!
//! Each flow owns its validation, session polling, commit and operator-facing
//! error types. The session registries and clients stay in the parent facade;
//! no login state is duplicated here.

use std::sync::Arc;

use anyhow::Context;
use cardinal_api::admin::ZcodeLoginStarted;
use cardinal_api::admin::ZcodeLoginStatus;
use cardinal_api::admin::ZcodeTeamCandidate;
use cardinal_api::admin::ZcodeTeamSelection;
use jiff::Timestamp;
use uuid::Uuid;

use super::Admin;
use super::LOGIN_CAS_ATTEMPTS;
use super::ensure_openai_provider;
use super::resolve_login_proxy;
use super::workbuddy_probe_proxy;
use crate::admin::ZcodeLoginError;
use crate::admin::ZcodeLoginTarget;
use crate::admin::ZcodeSelectOutcome;
use crate::admin_ops::{
    CursorLoginStarted, OpenaiLoginStarted, OpencodeLoginStarted, WorkbuddyLoginStarted,
};
use crate::credentials::AuthKind;
use crate::credentials::CursorOAuth;
use crate::cursor;
use crate::openai::OpenaiOAuth;
use crate::openai::auth as openai_auth;
use crate::openai::login as openai_login;
use crate::opencode::OpencodeOAuth;
use crate::opencode::auth;
use crate::opencode::auth::TokenGrant;
use crate::opencode::login;
use crate::opencode::login::SessionState;
use crate::probe;
use crate::store;
use crate::workbuddy;
use crate::workbuddy::WorkbuddyOAuth;
use crate::workbuddy::auth::AccountPoll;
use crate::workbuddy::auth::TokenPoll;
use crate::workbuddy::login::SessionState as WorkbuddySessionState;
use crate::zcode::LoginProvider;
use crate::zcode::Plan;
use crate::zcode::ZcodeError;
use crate::zcode::ZcodeOAuth;
use crate::zcode::auth as zcode_auth;
use crate::zcode::auth::AuthError as ZcodeAuthError;
use crate::zcode::auth::PollVerdict;
use crate::zcode::auth::ReadyLogin;
use crate::zcode::login as zcode_login;
use crate::zcode::models_for;
use crate::zcode::resolve_family;

pub struct WorkbuddyLoginRequest<'a> {
    pub provider_id: i64,
    pub label: &'a str,
    pub key_id: Option<i64>,
    pub group_ids: &'a [i64],
    pub max_concurrency: Option<i32>,
    pub request_interval_ms: Option<i32>,
    pub proxy_url: Option<&'a str>,
}

pub struct OpencodeLoginRequest<'a> {
    pub provider_id: i64,
    pub label: &'a str,
    pub key_id: Option<i64>,
    pub group_ids: &'a [i64],
    pub max_concurrency: Option<i32>,
    pub request_interval_ms: Option<i32>,
    pub proxy_url: Option<&'a str>,
}

pub struct CursorLoginRequest<'a> {
    pub provider_id: i64,
    pub label: &'a str,
    pub key_id: Option<i64>,
    pub group_ids: &'a [i64],
    pub max_concurrency: Option<i32>,
    pub request_interval_ms: Option<i32>,
    pub proxy_url: Option<&'a str>,
}

impl Admin {
    /// Start a WorkBuddy browser login. Validation and all database reads happen
    /// before the vendor is contacted, so rejected input leaves no session or
    /// row behind.
    pub async fn start_workbuddy_login(
        &self,
        request: WorkbuddyLoginRequest<'_>,
    ) -> Result<WorkbuddyLoginStarted, WorkbuddyLoginError> {
        let WorkbuddyLoginRequest {
            provider_id,
            label,
            key_id,
            group_ids,
            max_concurrency,
            request_interval_ms,
            proxy_url,
        } = request;
        let wiring = self.workbuddy_login.as_ref().ok_or_else(|| {
            WorkbuddyLoginError::Internal(anyhow::anyhow!("WorkBuddy login is not wired"))
        })?;
        let Some(provider) = store::get_provider(&self.pool, provider_id).await? else {
            return Err(WorkbuddyLoginError::ProviderNotFound(provider_id));
        };
        let Some(build) = crate::capabilities::workbuddy::Build::of(&provider.name) else {
            return Err(WorkbuddyLoginError::NotWorkbuddyProvider(provider_id));
        };
        if max_concurrency.is_some_and(|limit| limit <= 0) {
            return Err(WorkbuddyLoginError::Invalid(
                "max_concurrency must be positive".to_owned(),
            ));
        }
        if request_interval_ms.is_some_and(|interval| interval <= 0) {
            return Err(WorkbuddyLoginError::Invalid(
                "request_interval_ms must be positive".to_owned(),
            ));
        }
        let keys = store::list_provider_keys(&self.pool, provider_id).await?;
        let (label, key_id, group_ids, egress_url, persist_url) = match key_id {
            Some(key_id) => {
                let Some(existing) = keys.iter().find(|row| row.id == key_id) else {
                    return Err(WorkbuddyLoginError::KeyNotFound(key_id));
                };
                if existing.auth_kind != AuthKind::WorkbuddyOauth.as_str() {
                    return Err(WorkbuddyLoginError::KeyNotFound(key_id));
                }
                let choice = resolve_login_proxy(proxy_url, existing.proxy_url.as_deref());
                (
                    existing.label.clone(),
                    Some(key_id),
                    Vec::new(),
                    choice.egress_url.map(str::to_owned),
                    choice.persist_url.map(str::to_owned),
                )
            }
            None => {
                let label = label.trim();
                if label.is_empty() {
                    return Err(WorkbuddyLoginError::Invalid(
                        "label must not be empty".to_owned(),
                    ));
                }
                if keys.iter().any(|row| row.label == label) {
                    return Err(WorkbuddyLoginError::LabelConflict(label.to_owned()));
                }
                if !store::key_groups_exist(&self.pool, group_ids).await? {
                    return Err(WorkbuddyLoginError::Invalid("unknown group id".to_owned()));
                }
                (
                    label.to_owned(),
                    None,
                    group_ids.to_vec(),
                    proxy_url.map(str::to_owned),
                    proxy_url.map(str::to_owned),
                )
            }
        };
        let client = Arc::new(wiring.client.with_dns(provider.dns));
        let login_proxy =
            crate::upstream::ProxySpec::from_stored(egress_url.as_deref(), key_id.unwrap_or(0));
        let started = client
            .start(
                &provider.base_url,
                workbuddy::auth::BuildInfo {
                    platform: build.platform(),
                    app: build.app(),
                },
                login_proxy.as_ref(),
            )
            .await
            .map_err(|error| WorkbuddyLoginError::Internal(anyhow::Error::new(error)))?;
        let now = Timestamp::now();
        let expires_at = now + jiff::SignedDuration::from_secs(WORKBUDDY_LOGIN_LIFETIME_SECS);
        let (id, session) = wiring
            .logins
            .start(started.state, started.auth_url, expires_at, now);
        let poll = WorkbuddyLoginPoll {
            session,
            client,
            provider,
            build,
            label,
            key_id,
            group_ids,
            max_concurrency,
            request_interval_ms,
            proxy_url: persist_url,
            egress_proxy_url: egress_url,
        };
        tokio::spawn(self.clone().drive_workbuddy_login(poll));
        Ok(WorkbuddyLoginStarted {
            session: id.to_string(),
            login_url: wiring
                .logins
                .get(&id, now)
                .map(|session| session.login_url().to_owned())
                .unwrap_or_default(),
            expires_in: WORKBUDDY_LOGIN_LIFETIME_SECS as u64,
        })
    }

    async fn drive_workbuddy_login(self, poll: WorkbuddyLoginPoll) {
        let WorkbuddyLoginPoll {
            session,
            client,
            provider,
            build,
            label,
            key_id,
            group_ids,
            max_concurrency,
            request_interval_ms,
            proxy_url,
            egress_proxy_url,
        } = poll;
        let build_info = workbuddy::auth::BuildInfo {
            platform: build.platform(),
            app: build.app(),
        };
        let login_proxy = crate::upstream::ProxySpec::from_stored(
            egress_proxy_url.as_deref(),
            key_id.unwrap_or(0),
        );
        let proxy = login_proxy.as_ref();
        let wait = std::time::Duration::from_millis(WORKBUDDY_LOGIN_POLL_MS);
        let mut token = None;
        loop {
            tokio::time::sleep(wait).await;
            if session.state().is_terminal() {
                return;
            }
            if Timestamp::now() >= session.expires_at() {
                session.finish(WorkbuddySessionState::Expired, Timestamp::now());
                return;
            }
            if token.is_none() {
                match client
                    .poll_token(
                        &provider.base_url,
                        build_info,
                        session.vendor_state(),
                        proxy,
                    )
                    .await
                {
                    Ok(TokenPoll::Pending) => continue,
                    Ok(TokenPoll::Ready(bundle)) => token = Some(*bundle),
                    Err(error) => {
                        tracing::warn!(provider = %provider.name, %error, "WorkBuddy token poll failed");
                        session.finish(
                            WorkbuddySessionState::Failed {
                                message: WORKBUDDY_LOGIN_BACKEND_MESSAGE.to_owned(),
                            },
                            Timestamp::now(),
                        );
                        return;
                    }
                }
            }
            let Some(bundle) = token.as_ref() else {
                continue;
            };
            match client
                .poll_account(
                    &provider.base_url,
                    build_info,
                    session.vendor_state(),
                    &bundle.access_token,
                    proxy,
                )
                .await
            {
                Ok(AccountPoll::Pending) => {}
                Ok(AccountPoll::Ready { uid, account_name }) => {
                    let Some(mut bundle) = token.take() else {
                        tracing::warn!(
                            provider = %provider.name,
                            "WorkBuddy account poll returned ready without a token"
                        );
                        session.finish(
                            WorkbuddySessionState::Failed {
                                message: WORKBUDDY_LOGIN_BACKEND_MESSAGE.to_owned(),
                            },
                            Timestamp::now(),
                        );
                        return;
                    };
                    bundle.uid = uid;
                    bundle.account_name = account_name;
                    let verdict = match self
                        .finish_workbuddy_login(
                            &LoginCommitFields {
                                provider: &provider,
                                label: &label,
                                key_id,
                                group_ids: &group_ids,
                                max_concurrency,
                                request_interval_ms,
                                proxy,
                            },
                            bundle,
                        )
                        .await
                    {
                        Ok(landed_key_id) => {
                            if let Some(url) = proxy_url.as_deref()
                                && let Err(error) = store::patch_provider_key(
                                    &self.pool,
                                    provider.id,
                                    landed_key_id,
                                    store::KeyPatch {
                                        proxy_url: Some(Some(url)),
                                        ..Default::default()
                                    },
                                )
                                .await
                            {
                                tracing::warn!(
                                    key_id = landed_key_id,
                                    error = %format!("{error:#}"),
                                    "WorkBuddy login key was created, but storing its proxy failed"
                                );
                            }
                            WorkbuddySessionState::Succeeded
                        }
                        Err(error) => {
                            tracing::warn!(
                                provider = %provider.name,
                                error = %format!("{error:#}"),
                                "WorkBuddy account login could not be committed"
                            );
                            WorkbuddySessionState::Failed {
                                message: login_failure_message(&error),
                            }
                        }
                    };
                    session.finish(verdict, Timestamp::now());
                    return;
                }
                Err(error) => {
                    tracing::warn!(provider = %provider.name, %error, "WorkBuddy account poll failed");
                    session.finish(
                        WorkbuddySessionState::Failed {
                            message: WORKBUDDY_LOGIN_BACKEND_MESSAGE.to_owned(),
                        },
                        Timestamp::now(),
                    );
                    return;
                }
            }
        }
    }

    async fn finish_workbuddy_login(
        &self,
        fields: &LoginCommitFields<'_>,
        bundle: WorkbuddyOAuth,
    ) -> anyhow::Result<i64> {
        let LoginCommitFields {
            provider,
            label,
            key_id,
            group_ids,
            max_concurrency,
            request_interval_ms,
            proxy,
        } = *fields;
        bundle.validate()?;
        let key_id = match key_id {
            Some(key_id) => {
                let Some(expected) = store::workbuddy_oauth(&self.pool, key_id).await? else {
                    anyhow::bail!("WorkBuddy account key no longer exists")
                };
                if !store::replace_workbuddy_oauth(&self.pool, key_id, &expected, &bundle).await? {
                    anyhow::bail!("WorkBuddy account key changed while login was completing")
                }
                key_id
            }
            None => {
                store::insert_workbuddy_provider_key_with_groups(
                    &self.pool,
                    provider.id,
                    label,
                    bundle.clone(),
                    store::NewKeyExtras {
                        proxy_url: None,
                        group_ids: Some(group_ids),
                        request_interval_ms,
                        max_concurrency,
                        allowed_models: None,
                    },
                )
                .await?
            }
        };
        if let Some(tokens) = &self.workbuddy_tokens {
            tokens.adopt(key_id, bundle.clone());
            let key = store::list_keys_by_ids(&self.pool, &[key_id])
                .await?
                .into_iter()
                .next()
                .ok_or_else(|| anyhow::anyhow!("WorkBuddy account key disappeared"))?;
            let stored_proxy =
                crate::upstream::ProxySpec::from_stored(key.proxy_url.as_deref(), key.id);
            match self
                .probe_workbuddy_models(
                    provider,
                    &key,
                    workbuddy_probe_proxy(proxy, stored_proxy.as_ref()),
                )
                .await
            {
                Ok(models) => {
                    if let Err(error) = store::update_key_models(&self.pool, key_id, &models).await
                    {
                        tracing::warn!(key_id, error = %format!("{error:#}"), "WorkBuddy model snapshot persistence failed after login");
                    }
                }
                Err(error) => {
                    tracing::warn!(key_id, error = %format!("{error:#}"), "WorkBuddy model probe failed after login")
                }
            }
        }
        self.refresh_route_cache().await?;
        self.activity.quota_refreshed();
        Ok(key_id)
    }

    pub fn workbuddy_login_status(
        &self,
        session: &str,
    ) -> anyhow::Result<Option<workbuddy::login::Status>> {
        let id = Uuid::parse_str(session).map_err(|_| anyhow::anyhow!("invalid login session"))?;
        let wiring = self
            .workbuddy_login
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("WorkBuddy login is not wired"))?;
        Ok(wiring.logins.status(&id, Timestamp::now()))
    }

    pub fn cancel_workbuddy_login(&self, session: &str) -> anyhow::Result<bool> {
        let id = Uuid::parse_str(session).map_err(|_| anyhow::anyhow!("invalid login session"))?;
        let wiring = self
            .workbuddy_login
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("WorkBuddy login is not wired"))?;
        Ok(wiring.logins.cancel(&id, Timestamp::now()))
    }
}

impl Admin {
    /// Start one OpenCode Console device login; the browser half comes back
    /// here and the rest of the handshake continues in the background.
    ///
    /// Every check runs before the console is dialed, so a rejected request
    /// leaves no session behind: the provider must be an OpenCode gateway on an
    /// inference protocol, `group_ids` must name existing groups, and `label`
    /// must be free (a taken label is a conflict, not an overwrite). For a
    /// re-login (`key_id`) the row must exist and already be an
    /// `opencode_oauth` account, whose label and memberships stay untouched.
    ///
    /// The poller is spawned here and owns everything after this call — the
    /// session, the account it creates or replaces, and its verdict — because a
    /// login outlives the HTTP request that started it. Its state therefore
    /// lives in the shared registry ([`login::OpencodeLogins`]), not in this
    /// call.
    pub async fn start_opencode_login(
        &self,
        request: OpencodeLoginRequest<'_>,
    ) -> Result<OpencodeLoginStarted, OpencodeLoginError> {
        let OpencodeLoginRequest {
            provider_id,
            label,
            key_id,
            group_ids,
            max_concurrency,
            request_interval_ms,
            proxy_url,
        } = request;
        let wiring = self.opencode_login()?;
        let Some(provider) = store::get_provider(&self.pool, provider_id).await? else {
            return Err(OpencodeLoginError::ProviderNotFound(provider_id));
        };
        ensure_opencode_provider(&provider)?;
        if max_concurrency.is_some_and(|limit| limit <= 0) {
            return Err(OpencodeLoginError::Invalid(
                "max_concurrency must be positive".to_owned(),
            ));
        }
        if request_interval_ms.is_some_and(|interval| interval <= 0) {
            return Err(OpencodeLoginError::Invalid(
                "request_interval_ms must be positive".to_owned(),
            ));
        }
        let keys = store::list_provider_keys(&self.pool, provider_id).await?;
        let (label, key_id, group_ids, egress_url, persist_url) = match key_id {
            Some(key_id) => {
                let Some(existing) = keys.iter().find(|row| row.id == key_id) else {
                    return Err(OpencodeLoginError::KeyNotFound(key_id));
                };
                if existing.auth_kind != AuthKind::OpencodeOauth.as_str() {
                    return Err(OpencodeLoginError::KeyNotFound(key_id));
                }
                // A re-login replaces the credential of an account that already
                // exists and is configured: the key editor's PATCH owns its
                // label and memberships, so the login neither reads nor rewrites
                // them. The stored proxy is reused for egress only.
                let choice = resolve_login_proxy(proxy_url, existing.proxy_url.as_deref());
                (
                    existing.label.clone(),
                    Some(key_id),
                    Vec::new(),
                    choice.egress_url.map(str::to_owned),
                    choice.persist_url.map(str::to_owned),
                )
            }
            None => {
                let label = label.trim();
                if label.is_empty() {
                    return Err(OpencodeLoginError::Invalid(
                        "label must not be empty".to_owned(),
                    ));
                }
                if keys.iter().any(|row| row.label == label) {
                    return Err(OpencodeLoginError::LabelConflict(label.to_owned()));
                }
                if !store::key_groups_exist(&self.pool, group_ids).await? {
                    return Err(OpencodeLoginError::Invalid("unknown group id".to_owned()));
                }
                (
                    label.to_owned(),
                    None,
                    group_ids.to_vec(),
                    proxy_url.map(str::to_owned),
                    proxy_url.map(str::to_owned),
                )
            }
        };
        let login_proxy =
            crate::upstream::ProxySpec::from_stored(egress_url.as_deref(), key_id.unwrap_or(0));
        let code = wiring
            .client
            .device_code(auth::DEFAULT_SERVER, login_proxy.as_ref())
            .await
            .context("starting an OpenCode device login")?;
        let auth::DeviceCode {
            device_code,
            user_code,
            verification_url,
            expires_in,
            interval,
        } = code;
        // The console's lifetime is trusted for the answer but bounded for the
        // session: a bogus `expires_in` must not park a session in the registry
        // (and a poller) for the life of the process.
        let lifetime = i64::try_from(expires_in)
            .unwrap_or(i64::MAX)
            .min(LOGIN_MAX_LIFETIME_SECS);
        let now = Timestamp::now();
        let session = login::Session::new(
            device_code,
            now + jiff::SignedDuration::from_secs(lifetime),
            key_id,
        );
        let (id, session) = wiring.logins.insert(session, now);
        let poll = LoginPoll {
            session,
            client: Arc::clone(&wiring.client),
            provider,
            label,
            group_ids,
            max_concurrency,
            request_interval_ms,
            interval,
            proxy_url: persist_url,
            egress_proxy_url: egress_url,
        };
        tokio::spawn(self.clone().drive_opencode_login(poll));
        Ok(OpencodeLoginStarted {
            session: id.to_string(),
            user_code,
            verification_url,
            expires_in,
            interval,
        })
    }

    /// Drive one started login to its verdict: wait `interval`, trade the
    /// device code, back off on `slow_down`, give up at the deadline, and on
    /// `Ready` commit the account and land the session.
    ///
    /// A transient console failure (unreachable, 5xx, 429) only skips a round:
    /// the grant still lives, and a DNS blip must not kill a login the human is
    /// completing. The deadline ends it either way.
    async fn drive_opencode_login(self, poll: LoginPoll) {
        let LoginPoll {
            session,
            client,
            provider,
            label,
            group_ids,
            max_concurrency,
            request_interval_ms,
            interval,
            proxy_url,
            egress_proxy_url,
        } = poll;
        let login_proxy = crate::upstream::ProxySpec::from_stored(egress_proxy_url.as_deref(), 0);
        let proxy = login_proxy.as_ref();
        let mut wait = std::time::Duration::from_secs(interval.max(LOGIN_MIN_INTERVAL_SECS));
        loop {
            tokio::time::sleep(wait).await;
            // Cancelled between ticks: the cancel already wrote the verdict.
            if session.is_terminal() {
                return;
            }
            let now = Timestamp::now();
            if now >= session.expires_at() {
                session.finish(SessionState::Expired, now);
                return;
            }
            match client
                .poll_device_token(auth::DEFAULT_SERVER, session.device_code(), proxy)
                .await
            {
                Ok(TokenGrant::Pending) => {}
                Ok(TokenGrant::SlowDown) => {
                    wait = std::time::Duration::from_secs(
                        wait.as_secs().saturating_add(LOGIN_SLOW_DOWN_STEP_SECS),
                    );
                }
                Ok(TokenGrant::Expired) => {
                    session.finish(SessionState::Expired, Timestamp::now());
                    return;
                }
                Ok(TokenGrant::Ready(token)) => {
                    // The poll's own round trip may have outlived the grant: a
                    // session the registry (or this loop's next round) will
                    // report `expired` must not leave a key behind. Re-check
                    // before committing and drop the grant when it lost the
                    // race; the token itself never reaches a log line.
                    let approved_at = Timestamp::now();
                    if approved_at >= session.expires_at() {
                        tracing::warn!(
                            provider = %provider.name,
                            key_id = ?session.key_id(),
                            "OpenCode login was approved after its grant deadline; discarding the issued grant"
                        );
                        session.finish(SessionState::Expired, approved_at);
                        return;
                    }
                    let verdict = match self
                        .finish_opencode_login(
                            &LoginCommitFields {
                                provider: &provider,
                                label: &label,
                                key_id: session.key_id(),
                                group_ids: &group_ids,
                                max_concurrency,
                                request_interval_ms,
                                proxy,
                            },
                            token,
                        )
                        .await
                    {
                        Ok(key_id) => {
                            if let Some(url) = proxy_url.as_deref()
                                && let Err(error) = store::patch_provider_key(
                                    &self.pool,
                                    provider.id,
                                    key_id,
                                    store::KeyPatch {
                                        proxy_url: Some(Some(url)),
                                        ..Default::default()
                                    },
                                )
                                .await
                            {
                                tracing::warn!(
                                    key_id,
                                    error = %format!("{error:#}"),
                                    "OpenCode login key was created, but storing its proxy failed"
                                );
                            }
                            SessionState::Succeeded { key_id }
                        }
                        Err(error) => {
                            tracing::warn!(
                                provider = %provider.name,
                                error = %format!("{error:#}"),
                                "OpenCode account login could not be committed"
                            );
                            // The session state is GUI text, so it carries a
                            // fixed message: a store error's DETAIL can quote
                            // the row (tokens included).
                            SessionState::Failed {
                                message: login_failure_message(&error),
                            }
                        }
                    };
                    session.finish(verdict, Timestamp::now());
                    return;
                }
                Err(error) if is_transient_poll_failure(&error) => {
                    tracing::warn!(
                        %error,
                        "OpenCode device poll failed transiently; retrying until the grant expires"
                    );
                }
                Err(error) => {
                    session.finish(
                        SessionState::Failed {
                            message: error.to_string(),
                        },
                        Timestamp::now(),
                    );
                    return;
                }
            }
        }
    }

    /// Commit one approved login: read the account's display identity from the
    /// console (best effort — decoration only), build and validate the bundle,
    /// persist it, probe the model catalogue, adopt the bundle into the bearer
    /// cache and refresh the route cache. Returns the account key id.
    ///
    /// Only persistence can fail the login. A missing display email, an
    /// unreachable catalogue or a failed cache refresh degrade to warnings: the
    /// credential is already committed, and the first dispatch refreshes what
    /// this step missed.
    async fn finish_opencode_login(
        &self,
        fields: &LoginCommitFields<'_>,
        token: auth::ReadyToken,
    ) -> anyhow::Result<i64> {
        let LoginCommitFields {
            provider,
            label,
            key_id,
            group_ids,
            max_concurrency,
            request_interval_ms,
            proxy,
        } = *fields;
        let wiring = self.opencode_login()?;
        let expires_at = token.expires_at(Timestamp::now());
        let auth::ReadyToken {
            access_token,
            refresh_token,
            org_id,
            ..
        } = token;
        let email = match wiring
            .client
            .fetch_account(auth::DEFAULT_SERVER, &access_token, proxy)
            .await
        {
            Ok(account) => Some(account.email),
            Err(error) => {
                tracing::warn!(
                    %error,
                    "OpenCode account lookup failed after login; storing the account without an email"
                );
                None
            }
        };
        let org_name = match wiring
            .client
            .fetch_organizations(auth::DEFAULT_SERVER, &access_token, proxy)
            .await
        {
            Ok(organizations) => org_id.as_deref().and_then(|org_id| {
                organizations
                    .iter()
                    .find(|org| org.id == org_id)
                    .map(|org| org.name.clone())
            }),
            Err(error) => {
                tracing::warn!(
                    %error,
                    "OpenCode organization lookup failed after login; storing the account without an organization name"
                );
                None
            }
        };
        let bundle = OpencodeOAuth {
            access_token,
            refresh_token,
            expires_at,
            server: auth::DEFAULT_SERVER.to_owned(),
            org_id,
            org_name,
            email,
        };
        bundle.validate()?;
        let key_id = match key_id {
            Some(key_id) => {
                self.replace_opencode_bundle(key_id, &bundle).await?;
                key_id
            }
            None => {
                self.insert_opencode_bundle(
                    provider,
                    label,
                    group_ids,
                    max_concurrency,
                    request_interval_ms,
                    &bundle,
                )
                .await?
            }
        };
        // The credential is committed: everything below is best effort, and the
        // new bearer is the one just minted, so the catalogue probe runs before
        // the cache adoption (which consumes the bundle).
        match probe::fetch_models(
            &provider.base_url,
            &provider.protocol,
            &provider.auth_scheme,
            &probe::ProbeCredentials {
                api_key: &bundle.access_token,
                org_id: bundle.org_id.as_deref(),
            },
            &self.transport,
            provider.dns,
            proxy,
        )
        .await
        {
            Ok(models) => {
                if let Err(error) = store::update_key_models(&self.pool, key_id, &models).await {
                    tracing::warn!(
                        key_id,
                        error = %format!("{error:#}"),
                        "model snapshot persistence failed after a successful OpenCode login"
                    );
                }
            }
            Err(error) => tracing::warn!(
                key_id,
                error = %format!("{error:#}"),
                "model probe failed after a successful OpenCode login; the key keeps its old snapshot"
            ),
        }
        match &self.opencode_tokens {
            Some(tokens) => {
                tokens.adopt(key_id, bundle);
            }
            None => tracing::warn!(
                key_id,
                "OpenCode token manager is not wired; the first dispatch will read the row instead of this cache"
            ),
        }
        if let Err(error) = self.refresh_route_cache().await {
            tracing::warn!(
                key_id,
                error = %format!("{error:#}"),
                "route cache refresh after an OpenCode login failed"
            );
        }
        // The account list changed: the same signal a quota round sends, so an
        // open GUI re-reads its account cards instead of waiting for the poll.
        self.activity.quota_refreshed();
        Ok(key_id)
    }

    /// Create the account key a fresh login lands on, attaching the form's
    /// group memberships the way the Kiro import attaches them.
    async fn insert_opencode_bundle(
        &self,
        provider: &store::ProviderRow,
        label: &str,
        group_ids: &[i64],
        max_concurrency: Option<i32>,
        request_interval_ms: Option<i32>,
        bundle: &OpencodeOAuth,
    ) -> anyhow::Result<i64> {
        // One clone for the row: the caller still needs the bundle for the
        // catalogue probe and the cache adoption, and this path runs once per
        // manual login rather than per request.
        let key_id = store::insert_opencode_provider_key(
            &self.pool,
            provider.id,
            label,
            bundle.clone(),
            store::NewKeyExtras {
                proxy_url: None,
                group_ids: None,
                request_interval_ms,
                max_concurrency,
                allowed_models: None,
            },
        )
        .await?;
        if !group_ids.is_empty() {
            // The insert and the memberships are two statements (the public
            // store surface attaches groups through the key PATCH), so a race
            // with a group delete can leave the row without them. The key row is
            // already committed, though: failing the login here would report a
            // dead account that exists, so the memberships degrade to a warning
            // and the key editor owns attaching them.
            if let Err(error) = store::patch_provider_key(
                &self.pool,
                provider.id,
                key_id,
                store::KeyPatch {
                    group_ids: Some(group_ids),
                    ..Default::default()
                },
            )
            .await
            {
                tracing::warn!(
                    key_id,
                    provider = provider.id,
                    groups = group_ids.len(),
                    error = %format!("{error:#}"),
                    "OpenCode account key was created, but attaching its groups failed; attach them from the key editor"
                );
            }
        }
        Ok(key_id)
    }

    /// Write a re-login's bundle over the pinned row with one retry when a
    /// concurrent writer (a dispatch-time refresh of the same account) wins the
    /// compare-and-swap: the retry rereads the row it lost to, so the second
    /// attempt is still compared against the current bundle.
    async fn replace_opencode_bundle(
        &self,
        key_id: i64,
        bundle: &OpencodeOAuth,
    ) -> anyhow::Result<()> {
        for _ in 0..LOGIN_CAS_ATTEMPTS {
            let Some(stored) = store::opencode_oauth(&self.pool, key_id).await? else {
                anyhow::bail!(
                    "account key {key_id} no longer exists or is no longer an OpenCode account"
                );
            };
            if store::replace_opencode_oauth(&self.pool, key_id, &stored, bundle).await? {
                return Ok(());
            }
            tracing::warn!(
                key_id,
                "OpenCode login write lost the compare-and-swap; rereading the row"
            );
        }
        anyhow::bail!(
            "account key {key_id} was rewritten concurrently, so the login's bundle was not stored"
        )
    }

    /// One login's current state; `Ok(None)` when the id is unknown (never
    /// issued, or pruned after its verdict aged out). A login past its deadline
    /// is marked `Expired` here, so a status read never reports `waiting` for a
    /// grant that can no longer be approved.
    pub fn opencode_login_status(&self, session: &str) -> anyhow::Result<Option<SessionState>> {
        let wiring = self.opencode_login()?;
        let id: Uuid = match session.parse() {
            Ok(id) => id,
            Err(_) => return Ok(None),
        };
        let now = Timestamp::now();
        let Some(session) = wiring.logins.get(&id, now) else {
            return Ok(None);
        };
        let state = session.state();
        if state == SessionState::Waiting && now >= session.expires_at() {
            session.finish(SessionState::Expired, now);
            return Ok(Some(SessionState::Expired));
        }
        Ok(Some(state))
    }

    /// Cancel a waiting login; `Ok(false)` when the id is unknown or the login
    /// already has a verdict (a finished login is not cancellable, and the
    /// admin API answers 404 for both).
    pub fn cancel_opencode_login(&self, session: &str) -> anyhow::Result<bool> {
        let wiring = self.opencode_login()?;
        let id: Uuid = match session.parse() {
            Ok(id) => id,
            Err(_) => return Ok(false),
        };
        Ok(wiring.logins.cancel(&id, Timestamp::now()))
    }

    /// The wired login dependencies, or a configuration error: every login
    /// endpoint fails closed when the surface was built without them.
    fn opencode_login(&self) -> anyhow::Result<&OpencodeLogin> {
        self.opencode_login
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("OpenCode 登录需要已接线的 console 客户端与会话注册表"))
    }
}

impl Admin {
    /// Start an OpenAI Codex device login. A fresh login creates an account on
    /// `provider_id`; a re-login replaces the credential of an existing
    /// `openai_oauth` key and leaves its label, groups and cap alone.
    ///
    /// Every check runs before the issuer is dialed, so a rejected request leaves
    /// no session behind. The poller is spawned here and owns everything after
    /// this call, because a login outlives the HTTP request that started it.
    pub async fn start_openai_login(
        &self,
        target: OpenaiLoginTarget,
    ) -> Result<OpenaiLoginStarted, OpenaiLoginError> {
        let wiring = self.openai_login()?;
        let (
            provider,
            label,
            key_id,
            group_ids,
            max_concurrency,
            request_interval_ms,
            proxy_url,
            egress_url,
        ) = match target {
            OpenaiLoginTarget::Relogin { key_id, proxy_url } => {
                let existing = store::list_keys_by_ids(&self.pool, &[key_id]).await?;
                let Some(existing) = existing
                    .into_iter()
                    .find(|row| row.auth_kind == AuthKind::OpenaiOauth.as_str())
                else {
                    return Err(OpenaiLoginError::KeyNotFound(key_id));
                };
                let Some(provider) = store::get_provider(&self.pool, existing.provider_id).await?
                else {
                    return Err(OpenaiLoginError::ProviderNotFound(existing.provider_id));
                };
                let egress_url =
                    resolve_login_proxy(proxy_url.as_deref(), existing.proxy_url.as_deref())
                        .egress_url
                        .map(str::to_owned);
                (
                    provider,
                    existing.label,
                    Some(key_id),
                    Vec::new(),
                    None,
                    None,
                    proxy_url,
                    egress_url,
                )
            }
            OpenaiLoginTarget::New {
                provider_id,
                label,
                group_ids,
                max_concurrency,
                request_interval_ms,
                proxy_url,
            } => {
                let Some(provider) = store::get_provider(&self.pool, provider_id).await? else {
                    return Err(OpenaiLoginError::ProviderNotFound(provider_id));
                };
                let keys = store::list_provider_keys(&self.pool, provider_id).await?;
                if keys.iter().any(|row| row.label == label) {
                    return Err(OpenaiLoginError::LabelConflict(label));
                }
                if !store::key_groups_exist(&self.pool, &group_ids).await? {
                    return Err(OpenaiLoginError::Invalid("unknown group id".to_owned()));
                }
                let egress_url = proxy_url.clone();
                (
                    provider,
                    label,
                    None,
                    group_ids,
                    max_concurrency,
                    request_interval_ms,
                    proxy_url,
                    egress_url,
                )
            }
        };
        ensure_openai_provider(&provider)?;
        let login_proxy =
            crate::upstream::ProxySpec::from_stored(egress_url.as_deref(), key_id.unwrap_or(0));
        let grant = wiring
            .client
            .start_device(login_proxy.as_ref())
            .await
            .context("starting an OpenAI device login")?;
        let openai_auth::DeviceGrant {
            device_auth_id,
            user_code,
            interval,
        } = grant;
        let now = Timestamp::now();
        let session = openai_login::Session::new(
            device_auth_id,
            user_code.clone(),
            interval,
            now + jiff::SignedDuration::from_secs(OPENAI_LOGIN_LIFETIME_SECS),
            key_id,
        );
        let (id, session) = wiring.logins.insert(session, now);
        let poll = OpenaiLoginPoll {
            session,
            client: Arc::clone(&wiring.client),
            provider,
            label,
            group_ids,
            max_concurrency,
            request_interval_ms,
            proxy_url,
            egress_proxy_url: egress_url,
        };
        tokio::spawn(self.clone().drive_openai_login(poll));
        Ok(OpenaiLoginStarted {
            session: id.to_string(),
            user_code,
            verification_url: openai_login::VERIFICATION_URL,
            expires_in: OPENAI_LOGIN_LIFETIME_SECS.unsigned_abs(),
            interval: interval.as_secs(),
        })
    }

    /// Drive one started login to its verdict: wait, ask the issuer whether the
    /// operator approved, and on approval trade the code and commit the account.
    /// What each poll result means is [`decide_poll`]'s call; a transient issuer
    /// failure only skips a round, since the grant still lives.
    async fn drive_openai_login(self, poll: OpenaiLoginPoll) {
        let session = Arc::clone(&poll.session);
        let wait = openai_poll_wait(session.interval());
        let mut polls: u32 = 0;
        let login_proxy =
            crate::upstream::ProxySpec::from_stored(poll.egress_proxy_url.as_deref(), 0);
        let proxy = login_proxy.as_ref();
        loop {
            tokio::time::sleep(wait).await;
            // Cancelled between ticks: the cancel already wrote the verdict.
            if session.is_terminal() {
                return;
            }
            polls += 1;
            let observation = match poll
                .client
                .poll_device(session.device_auth_id(), session.user_code(), proxy)
                .await
            {
                Ok(openai_auth::PollVerdict::Pending) => PollObservation::Pending,
                Ok(openai_auth::PollVerdict::Approved(approval)) => {
                    // The poll's own round trip may have outlived the grant: a
                    // session the registry will report `expired` must not leave
                    // a key behind.
                    let approved_at = Timestamp::now();
                    if approved_at >= session.expires_at() {
                        tracing::warn!(
                            provider = %poll.provider.name,
                            key_id = ?session.key_id(),
                            "OpenAI login was approved after its grant deadline; discarding the approval"
                        );
                        session.finish(openai_login::SessionState::Expired, approved_at);
                        return;
                    }
                    let verdict = self.finish_openai_login(&poll, approval).await;
                    session.finish(verdict, Timestamp::now());
                    return;
                }
                Err(error) => {
                    tracing::warn!(%error, "OpenAI device poll failed");
                    observe_openai_failure(&error)
                }
            };
            match decide_poll(observation, Timestamp::now(), session.expires_at(), polls) {
                PollDecision::Continue => {}
                PollDecision::Expire => {
                    session.finish(openai_login::SessionState::Expired, Timestamp::now());
                    return;
                }
                PollDecision::Fail(message) => {
                    session.finish(
                        openai_login::SessionState::Failed {
                            message: message.to_owned(),
                        },
                        Timestamp::now(),
                    );
                    return;
                }
            }
        }
    }

    /// Commit one approved login and return its verdict: trade the approval
    /// for tokens, build the bundle, persist it, install it in the bearer
    /// cache, probe the model catalogue and refresh the route cache.
    ///
    /// Only the exchange and persistence can fail the login. A failed catalogue
    /// probe or cache refresh degrades to a warning: the credential is already
    /// committed and the first dispatch refreshes what this step missed. Every
    /// failure text is fixed; details go to the log (no token among them).
    async fn finish_openai_login(
        &self,
        poll: &OpenaiLoginPoll,
        approval: openai_auth::DeviceApproval,
    ) -> openai_login::SessionState {
        let provider = &poll.provider;
        let failed = |message: &str| openai_login::SessionState::Failed {
            message: message.to_owned(),
        };
        let exchange_proxy =
            crate::upstream::ProxySpec::from_stored(poll.egress_proxy_url.as_deref(), 0);
        let tokens = match poll
            .client
            .exchange_code(&approval, Timestamp::now(), exchange_proxy.as_ref())
            .await
        {
            Ok(tokens) => tokens,
            Err(error) => {
                tracing::warn!(provider = %provider.name, %error, "OpenAI code exchange failed");
                return failed(openai_exchange_failure_message(&error));
            }
        };
        let bundle = match tokens.into_bundle() {
            Ok(bundle) => bundle,
            Err(error) => {
                tracing::warn!(provider = %provider.name, %error, "OpenAI login produced no usable bundle");
                return failed(OPENAI_LOGIN_NO_WORKSPACE_MESSAGE);
            }
        };
        // Cancelled while the code exchange was in flight: no key may appear.
        if poll.session.is_terminal() {
            return poll.session.state();
        }
        let (email, plan_type) = (bundle.email.clone(), bundle.plan_type.clone());
        let key_id = match self.commit_openai_bundle(poll, &bundle).await {
            Ok(key_id) => key_id,
            Err(error) => {
                tracing::warn!(
                    provider = %provider.name,
                    error = %format!("{error:#}"),
                    "OpenAI account login could not be committed"
                );
                return failed(&openai_commit_failure_message(&error));
            }
        };
        // A supplied proxy is persisted once the key exists; on a re-login an
        // absent proxy leaves the row's existing proxy untouched (reuse).
        if let Some(url) = poll.proxy_url.as_deref()
            && let Err(error) = store::patch_provider_key(
                &self.pool,
                provider.id,
                key_id,
                store::KeyPatch {
                    proxy_url: Some(Some(url)),
                    ..Default::default()
                },
            )
            .await
        {
            tracing::warn!(
                key_id,
                error = %format!("{error:#}"),
                "OpenAI login key was created, but storing its proxy failed"
            );
        }
        // The credential is committed: everything below is best effort.
        if let Some(tokens) = &self.openai_tokens {
            let bearer = tokens.adopt(key_id, bundle);
            let result = match self.codex_version.as_ref() {
                Some(version) => {
                    probe::fetch_openai_codex_models(
                        key_id,
                        &bearer,
                        &self.transport,
                        provider.dns,
                        exchange_proxy.as_ref(),
                        version,
                    )
                    .await
                }
                None => Err(anyhow::anyhow!("OpenAI Codex version state is not wired")),
            };
            match result {
                Ok(models) => {
                    if let Err(error) = store::update_key_models(&self.pool, key_id, &models).await
                    {
                        tracing::warn!(
                            key_id,
                            error = %format!("{error:#}"),
                            "model snapshot persistence failed after a successful OpenAI login"
                        );
                    }
                }
                Err(error) => tracing::warn!(
                    key_id,
                    error = %format!("{error:#}"),
                    "model probe failed after a successful OpenAI login; the key keeps its old snapshot"
                ),
            }
        } else {
            tracing::warn!(
                key_id,
                "OpenAI token manager is not wired; the first dispatch will read the row instead of this cache"
            );
        }
        if let Err(error) = self.refresh_route_cache().await {
            tracing::warn!(
                key_id,
                error = %format!("{error:#}"),
                "route cache refresh after an OpenAI login failed"
            );
        }
        // The account list changed: an open GUI re-reads its account cards.
        self.activity.quota_refreshed();
        openai_login::SessionState::Succeeded {
            key_id,
            email,
            plan_type,
        }
    }

    /// Write the bundle: a new key row (with the form's group memberships) or
    /// the pinned row of a re-login. Returns the account key id.
    async fn commit_openai_bundle(
        &self,
        poll: &OpenaiLoginPoll,
        bundle: &OpenaiOAuth,
    ) -> anyhow::Result<i64> {
        let provider = &poll.provider;
        let group_ids = poll.group_ids.as_slice();
        if let Some(key_id) = poll.session.key_id() {
            self.replace_openai_bundle(key_id, bundle).await?;
            return Ok(key_id);
        }
        // One clone for the row: the caller still needs the bundle for the
        // cache adoption, and this runs once per manual login.
        let key_id = store::insert_openai_provider_key(
            &self.pool,
            provider.id,
            &poll.label,
            bundle.clone(),
            store::NewKeyExtras {
                proxy_url: None,
                group_ids: None,
                request_interval_ms: poll.request_interval_ms,
                max_concurrency: poll.max_concurrency,
                allowed_models: None,
            },
        )
        .await?;
        if !group_ids.is_empty()
            && let Err(error) = store::patch_provider_key(
                &self.pool,
                provider.id,
                key_id,
                store::KeyPatch {
                    group_ids: Some(group_ids),
                    ..Default::default()
                },
            )
            .await
        {
            // The key row is committed: failing the login would report a dead
            // account that exists, so the memberships degrade to a warning.
            tracing::warn!(
                key_id,
                provider = provider.id,
                groups = group_ids.len(),
                error = %format!("{error:#}"),
                "OpenAI account key was created, but attaching its groups failed; attach them from the key editor"
            );
        }
        Ok(key_id)
    }

    /// Write a re-login's bundle over the pinned row, retrying once when a
    /// dispatch-time refresh of the same account wins the compare-and-swap.
    async fn replace_openai_bundle(&self, key_id: i64, bundle: &OpenaiOAuth) -> anyhow::Result<()> {
        for _ in 0..OPENAI_LOGIN_CAS_ATTEMPTS {
            let Some(stored) = store::openai_oauth(&self.pool, key_id).await? else {
                anyhow::bail!(
                    "account key {key_id} no longer exists or is no longer an OpenAI account"
                );
            };
            if store::replace_openai_oauth(&self.pool, key_id, &stored, bundle).await? {
                return Ok(());
            }
            tracing::warn!(
                key_id,
                "OpenAI login write lost the compare-and-swap; rereading the row"
            );
        }
        anyhow::bail!(
            "account key {key_id} was rewritten concurrently, so the login's bundle was not stored"
        )
    }

    /// One login's current state; `Ok(None)` when the id is unknown (never
    /// issued, or pruned after its verdict aged out). The registry expires a
    /// waiting login past its deadline on read.
    pub fn openai_login_status(
        &self,
        session: &str,
    ) -> anyhow::Result<Option<openai_login::LoginStatus>> {
        let wiring = self.openai_login()?;
        let Ok(id) = session.parse::<Uuid>() else {
            return Ok(None);
        };
        Ok(wiring
            .logins
            .get(&id, Timestamp::now())
            .map(|session| session.status()))
    }

    /// Cancel a waiting login; `Ok(false)` when the id is unknown or the login
    /// already has a verdict (the admin API answers 404 for both).
    pub fn cancel_openai_login(&self, session: &str) -> anyhow::Result<bool> {
        let wiring = self.openai_login()?;
        let Ok(id) = session.parse::<Uuid>() else {
            return Ok(false);
        };
        Ok(wiring.logins.cancel(&id, Timestamp::now()))
    }

    /// The wired login dependencies, or a configuration error: every login
    /// endpoint fails closed when the surface was built without them.
    fn openai_login(&self) -> anyhow::Result<&OpenaiLogin> {
        self.openai_login
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("OpenAI 登录需要已接线的 issuer 客户端与会话注册表"))
    }
}

impl Admin {
    /// Start a Cursor browser login for `provider_id` (plan §2.1.2).
    ///
    /// Mints the challenge pair, registers the session, spawns the poller and
    /// returns the URL the operator opens. Same contract as
    /// [`Self::start_opencode_login`] for labels, re-logins (`key_id` must name
    /// an existing `cursor_oauth` row) and groups. Nothing here touches the
    /// local Cursor app's stores (D5): the operator's browser signs in.
    pub async fn start_cursor_login(
        &self,
        request: CursorLoginRequest<'_>,
    ) -> Result<CursorLoginStarted, CursorLoginError> {
        let CursorLoginRequest {
            provider_id,
            label,
            key_id,
            group_ids,
            max_concurrency,
            request_interval_ms,
            proxy_url,
        } = request;
        let wiring = self.cursor_login()?;
        let Some(provider) = store::get_provider(&self.pool, provider_id).await? else {
            return Err(CursorLoginError::ProviderNotFound(provider_id));
        };
        ensure_cursor_provider(&provider)?;
        if max_concurrency.is_some_and(|limit| limit <= 0) {
            return Err(CursorLoginError::Invalid(
                "max_concurrency must be positive".to_owned(),
            ));
        }
        if request_interval_ms.is_some_and(|interval| interval <= 0) {
            return Err(CursorLoginError::Invalid(
                "request_interval_ms must be positive".to_owned(),
            ));
        }
        let keys = store::list_provider_keys(&self.pool, provider_id).await?;
        let (label, key_id, group_ids, egress_url, persist_url) = match key_id {
            Some(key_id) => {
                let Some(existing) = keys.iter().find(|row| row.id == key_id) else {
                    return Err(CursorLoginError::KeyNotFound(key_id));
                };
                if existing.auth_kind != AuthKind::CursorOauth.as_str() {
                    return Err(CursorLoginError::KeyNotFound(key_id));
                }
                let choice = resolve_login_proxy(proxy_url, existing.proxy_url.as_deref());
                (
                    existing.label.clone(),
                    Some(key_id),
                    Vec::new(),
                    choice.egress_url.map(str::to_owned),
                    choice.persist_url.map(str::to_owned),
                )
            }
            None => {
                let label = label.trim();
                if label.is_empty() {
                    return Err(CursorLoginError::Invalid(
                        "label must not be empty".to_owned(),
                    ));
                }
                if keys.iter().any(|row| row.label == label) {
                    return Err(CursorLoginError::LabelConflict(label.to_owned()));
                }
                if !store::key_groups_exist(&self.pool, group_ids).await? {
                    return Err(CursorLoginError::Invalid("unknown group id".to_owned()));
                }
                (
                    label.to_owned(),
                    None,
                    group_ids.to_vec(),
                    proxy_url.map(str::to_owned),
                    proxy_url.map(str::to_owned),
                )
            }
        };
        let challenge = cursor::auth::Challenge::new();
        let login_url = challenge.login_url();
        let now = Timestamp::now();
        let session = cursor::login::Session::new(
            challenge,
            now + jiff::SignedDuration::from_secs(CURSOR_LOGIN_LIFETIME_SECS),
            key_id,
        );
        let (id, session) = wiring.logins.insert(session, now);
        let poll = CursorLoginPoll {
            session,
            client: Arc::clone(&wiring.client),
            provider,
            label,
            group_ids,
            max_concurrency,
            request_interval_ms,
            proxy_url: persist_url,
            egress_proxy_url: egress_url,
        };
        tokio::spawn(self.clone().drive_cursor_login(poll));
        Ok(CursorLoginStarted {
            session: id.to_string(),
            login_url,
            expires_in: CURSOR_LOGIN_LIFETIME_SECS.unsigned_abs(),
        })
    }

    /// Drive one started Cursor login to its verdict: poll every 500ms, keep
    /// going on 404 and on transient failures, stop at the deadline, end on a
    /// policy refusal, and on `Ready` commit the account.
    async fn drive_cursor_login(self, poll: CursorLoginPoll) {
        let CursorLoginPoll {
            session,
            client,
            provider,
            label,
            group_ids,
            max_concurrency,
            request_interval_ms,
            proxy_url,
            egress_proxy_url,
        } = poll;
        let login_proxy = crate::upstream::ProxySpec::from_stored(egress_proxy_url.as_deref(), 0);
        let proxy = login_proxy.as_ref();
        let wait = std::time::Duration::from_millis(CURSOR_LOGIN_POLL_MS);
        loop {
            tokio::time::sleep(wait).await;
            if session.is_terminal() {
                return;
            }
            let now = Timestamp::now();
            if now >= session.expires_at() {
                session.finish(cursor::login::SessionState::Expired, now);
                return;
            }
            match client.poll(session.challenge(), proxy).await {
                Ok(cursor::auth::PollVerdict::Waiting) => {}
                Ok(cursor::auth::PollVerdict::PolicyRefused) => {
                    tracing::warn!(
                        provider = %provider.name,
                        key_id = ?session.key_id(),
                        "Cursor login was refused by the account's sign-in policy"
                    );
                    session.finish(
                        cursor::login::SessionState::Failed {
                            message: CURSOR_LOGIN_POLICY_MESSAGE.to_owned(),
                        },
                        Timestamp::now(),
                    );
                    return;
                }
                Ok(cursor::auth::PollVerdict::Ready(token)) => {
                    let landed_at = Timestamp::now();
                    if landed_at >= session.expires_at() {
                        tracing::warn!(
                            provider = %provider.name,
                            key_id = ?session.key_id(),
                            "Cursor login landed after its deadline; discarding the issued tokens"
                        );
                        session.finish(cursor::login::SessionState::Expired, landed_at);
                        return;
                    }
                    let verdict = match self
                        .finish_cursor_login(
                            &LoginCommitFields {
                                provider: &provider,
                                label: &label,
                                key_id: session.key_id(),
                                group_ids: &group_ids,
                                max_concurrency,
                                request_interval_ms,
                                proxy,
                            },
                            token,
                        )
                        .await
                    {
                        Ok(landed @ cursor::login::SessionState::Succeeded { key_id, .. }) => {
                            if let Some(url) = proxy_url.as_deref()
                                && let Err(error) = store::patch_provider_key(
                                    &self.pool,
                                    provider.id,
                                    key_id,
                                    store::KeyPatch {
                                        proxy_url: Some(Some(url)),
                                        ..Default::default()
                                    },
                                )
                                .await
                            {
                                tracing::warn!(
                                    key_id,
                                    error = %format!("{error:#}"),
                                    "Cursor login key was created, but storing its proxy failed"
                                );
                            }
                            landed
                        }
                        Ok(landed) => landed,
                        Err(error) => {
                            // Fixed GUI text; the detail (which may quote the
                            // row) goes to the log only.
                            tracing::warn!(
                                provider = %provider.name,
                                error = %format!("{error:#}"),
                                "Cursor account login could not be committed"
                            );
                            cursor::login::SessionState::Failed {
                                message: login_failure_message(&error),
                            }
                        }
                    };
                    session.finish(verdict, Timestamp::now());
                    return;
                }
                Err(error) if error.is_transient() => {
                    tracing::warn!(
                        %error,
                        "Cursor login poll failed transiently; retrying until the deadline"
                    );
                }
                Err(error) => {
                    tracing::warn!(%error, "Cursor login poll failed");
                    session.finish(
                        cursor::login::SessionState::Failed {
                            message: CURSOR_LOGIN_BACKEND_MESSAGE.to_owned(),
                        },
                        Timestamp::now(),
                    );
                    return;
                }
            }
        }
    }

    /// Commit one landed login: expiry from the access token's JWT `exp`
    /// (fail closed when unreadable), the account email (best effort), the
    /// bundle validated and persisted (insert, or CAS replace for a re-login),
    /// then the usable-models snapshot, the bearer-cache adoption, the route
    /// cache and the GUI signal — all best effort once the row is committed.
    async fn finish_cursor_login(
        &self,
        fields: &LoginCommitFields<'_>,
        token: cursor::auth::ReadyToken,
    ) -> anyhow::Result<cursor::login::SessionState> {
        let LoginCommitFields {
            provider,
            label,
            key_id,
            group_ids,
            max_concurrency,
            request_interval_ms,
            proxy,
        } = *fields;
        let wiring = self.cursor_login()?;
        let cursor::auth::ReadyToken {
            access_token,
            refresh_token,
            team_id,
        } = token;
        let Some(expires_at) = crate::upstream::cursor_tokens::jwt_expiry(&access_token) else {
            anyhow::bail!("the issued Cursor access token carries no readable expiry");
        };
        let email = wiring
            .client
            .email(&access_token, team_id.as_deref(), proxy)
            .await;
        let bundle = CursorOAuth {
            access_token,
            refresh_token,
            expires_at,
            email,
            team_id,
        };
        bundle.validate()?;
        let key_id = match key_id {
            Some(key_id) => {
                self.replace_cursor_bundle(key_id, &bundle).await?;
                key_id
            }
            None => {
                self.insert_cursor_bundle(
                    provider,
                    label,
                    group_ids,
                    max_concurrency,
                    request_interval_ms,
                    &bundle,
                )
                .await?
            }
        };
        match &self.cursor_tokens {
            Some(tokens) => {
                let bearer = tokens.adopt(key_id, &bundle);
                match probe::fetch_cursor_models(tokens.transport(), &bearer, provider.dns, proxy)
                    .await
                {
                    Ok(models) => {
                        if let Err(error) =
                            store::update_key_models(&self.pool, key_id, &models).await
                        {
                            tracing::warn!(
                                key_id,
                                error = %format!("{error:#}"),
                                "model snapshot persistence failed after a successful Cursor login"
                            );
                        }
                    }
                    Err(error) => tracing::warn!(
                        key_id,
                        error = %format!("{error:#}"),
                        "model probe failed after a successful Cursor login; the key keeps its old snapshot"
                    ),
                }
            }
            None => tracing::warn!(
                key_id,
                "Cursor token manager is not wired; the first dispatch will read the row instead of this cache"
            ),
        }
        if let Err(error) = self.refresh_route_cache().await {
            tracing::warn!(
                key_id,
                error = %format!("{error:#}"),
                "route cache refresh after a Cursor login failed"
            );
        }
        self.activity.quota_refreshed();
        Ok(cursor::login::SessionState::Succeeded {
            key_id,
            email: bundle.email,
            team_id: bundle.team_id,
        })
    }

    /// Create the account key a fresh Cursor login lands on (`api_key IS
    /// NULL`, the bundle plus email/team on the row), attaching the form's
    /// groups the way [`Self::insert_opencode_bundle`] does.
    async fn insert_cursor_bundle(
        &self,
        provider: &store::ProviderRow,
        label: &str,
        group_ids: &[i64],
        max_concurrency: Option<i32>,
        request_interval_ms: Option<i32>,
        bundle: &CursorOAuth,
    ) -> anyhow::Result<i64> {
        let key_id = store::insert_cursor_provider_key(
            &self.pool,
            provider.id,
            label,
            bundle.clone(),
            store::NewKeyExtras {
                proxy_url: None,
                group_ids: None,
                request_interval_ms,
                max_concurrency,
                allowed_models: None,
            },
        )
        .await?;
        if !group_ids.is_empty()
            && let Err(error) = store::patch_provider_key(
                &self.pool,
                provider.id,
                key_id,
                store::KeyPatch {
                    group_ids: Some(group_ids),
                    ..Default::default()
                },
            )
            .await
        {
            tracing::warn!(
                key_id,
                provider = provider.id,
                groups = group_ids.len(),
                error = %format!("{error:#}"),
                "Cursor account key was created, but attaching its groups failed; attach them from the key editor"
            );
        }
        Ok(key_id)
    }

    /// Write a re-login's bundle over the pinned row with one retry when a
    /// concurrent writer (a dispatch-time refresh) wins the compare-and-swap.
    async fn replace_cursor_bundle(&self, key_id: i64, bundle: &CursorOAuth) -> anyhow::Result<()> {
        for _ in 0..LOGIN_CAS_ATTEMPTS {
            let Some(stored) = store::cursor_oauth(&self.pool, key_id).await? else {
                anyhow::bail!(
                    "account key {key_id} no longer exists or is no longer a Cursor account"
                );
            };
            if store::replace_cursor_oauth(&self.pool, key_id, &stored, bundle).await? {
                return Ok(());
            }
            tracing::warn!(
                key_id,
                "Cursor login write lost the compare-and-swap; rereading the row"
            );
        }
        anyhow::bail!(
            "account key {key_id} was rewritten concurrently, so the login's bundle was not stored"
        )
    }

    /// One Cursor login's current state; `Ok(None)` when the id is unknown. A
    /// login past its deadline is marked `Expired` here.
    pub fn cursor_login_status(
        &self,
        session: &str,
    ) -> anyhow::Result<Option<cursor::login::SessionState>> {
        let wiring = self.cursor_login()?;
        let id: Uuid = match session.parse() {
            Ok(id) => id,
            Err(_) => return Ok(None),
        };
        let now = Timestamp::now();
        let Some(session) = wiring.logins.get(&id, now) else {
            return Ok(None);
        };
        let state = session.state();
        if state == cursor::login::SessionState::Waiting && now >= session.expires_at() {
            session.finish(cursor::login::SessionState::Expired, now);
            return Ok(Some(cursor::login::SessionState::Expired));
        }
        Ok(Some(state))
    }

    /// Cancel a waiting Cursor login; `Ok(false)` when the id is unknown or
    /// the login already has a verdict.
    pub fn cancel_cursor_login(&self, session: &str) -> anyhow::Result<bool> {
        let wiring = self.cursor_login()?;
        let id: Uuid = match session.parse() {
            Ok(id) => id,
            Err(_) => return Ok(false),
        };
        Ok(wiring.logins.cancel(&id, Timestamp::now()))
    }

    fn cursor_login(&self) -> anyhow::Result<&CursorLogin> {
        self.cursor_login
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Cursor 登录需要已接线的登录客户端与会话注册表"))
    }
}

// ---------- OpenCode account login ----------

/// How long a login poller waits between attempts before the console asks for
/// more (the protocol's floor; the console's `interval` only raises it).
const LOGIN_MIN_INTERVAL_SECS: u64 = 5;

/// Added to the poll interval every time the console answers `slow_down`.
const LOGIN_SLOW_DOWN_STEP_SECS: u64 = 5;

/// Ceiling on a login's lifetime. The console's `expires_in` is reported
/// verbatim to the GUI but bounded for the session: a bogus value must not park
/// a session (and a poller) in the registry for the life of the process.
const LOGIN_MAX_LIFETIME_SECS: i64 = 15 * 60;

/// The wiring a login needs: the stateless console client and the process's
/// session registry. Grouped so one `None` covers both, and
/// [`Admin::with_opencode_login`] is the single place that supplies them.
#[derive(Clone)]
pub(super) struct OpencodeLogin {
    pub(super) client: Arc<auth::Client>,
    pub(super) logins: login::OpencodeLogins,
}

/// The shared configuration a login's commit step needs, bundled so the finish
/// functions stay under clippy's argument ceiling while the proxy is resolved
/// once at the request boundary.
struct LoginCommitFields<'a> {
    provider: &'a store::ProviderRow,
    label: &'a str,
    key_id: Option<i64>,
    group_ids: &'a [i64],
    max_concurrency: Option<i32>,
    request_interval_ms: Option<i32>,
    proxy: Option<&'a crate::upstream::ProxySpec>,
}

/// Everything one spawned login needs to reach its verdict.
struct LoginPoll {
    session: Arc<login::Session>,
    client: Arc<auth::Client>,
    /// The provider the account belongs to: its endpoint, protocol and auth
    /// scheme are what the catalogue probe uses once the bundle is committed.
    provider: store::ProviderRow,
    /// The label of the key to create (ignored by a re-login).
    label: String,
    /// Groups to attach to a newly created key (ignored by a re-login).
    group_ids: Vec<i64>,
    max_concurrency: Option<i32>,
    request_interval_ms: Option<i32>,
    /// The console's poll cadence in seconds, before any `slow_down` backoff.
    interval: u64,
    /// Explicit request proxy only: persisted on the key after commit, never
    /// filled from the row so a re-login without a URL performs no DB write.
    proxy_url: Option<String>,
    /// The proxy the issuer exchange actually uses: the request URL, or a
    /// re-login's stored URL when the GUI withheld it.
    egress_proxy_url: Option<String>,
}

/// Why a login could not be started. The variants mirror the admin API's status
/// codes (404 / 400 / 409 / 500), so the handler maps them without parsing
/// messages.
#[derive(Debug, thiserror::Error)]
pub enum OpencodeLoginError {
    /// No such provider row.
    #[error("provider {0} does not exist")]
    ProviderNotFound(i64),
    /// The provider is not an OpenCode gateway, or speaks a protocol the
    /// console's tokens cannot authenticate.
    #[error(
        "provider {provider_id} is not an OpenCode gateway (protocol {protocol:?}, base_url {base_url:?})"
    )]
    NotOpencodeProvider {
        provider_id: i64,
        protocol: String,
        base_url: String,
    },
    /// A re-login named a row that is absent, or is not an OpenCode account.
    #[error("key {0} does not exist on this provider or is not an OpenCode account")]
    KeyNotFound(i64),
    /// Caller input: an empty label, a non-positive cap, an unknown group id.
    #[error("{0}")]
    Invalid(String),
    /// The label already names another key of this provider.
    #[error("a key with label {0:?} already exists on this provider")]
    LabelConflict(String),
    /// Wiring or storage failed. Never raised for caller input.
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

/// Whether the login may mint a console token for this provider: the endpoint
/// host must be OpenCode's gateway (Zen or Go) and the protocol one of the
/// inference protocols that gateway serves. The provider name is user-chosen,
/// so the wire host is the factual identity — the relay's own
/// [`crate::relay::is_opencode_upstream`] decides it, once for both planes.
fn ensure_opencode_provider(provider: &store::ProviderRow) -> Result<(), OpencodeLoginError> {
    let protocol = provider.protocol.as_str();
    let served = matches!(
        protocol,
        "openai_chat" | "anthropic_messages" | "openai_responses"
    );
    if served && crate::relay::is_opencode_upstream(&provider.base_url) {
        return Ok(());
    }
    Err(OpencodeLoginError::NotOpencodeProvider {
        provider_id: provider.id,
        protocol: provider.protocol.clone(),
        base_url: provider.base_url.clone(),
    })
}

/// The operator-facing reason an approved login could not be committed.
///
/// Never the raw error: the session state is shown in the GUI, and a store
/// failure's `DETAIL` can quote the row (credential bundle included), while a
/// vendor error can quote a request. The detail goes to the log instead.
fn login_failure_message(error: &anyhow::Error) -> String {
    match error.downcast_ref::<store::LabelTaken>() {
        // The label passed the pre-check and was taken before the commit.
        Some(taken) => format!(
            "a key with label {:?} already exists on this provider; log in again with another label",
            taken.label
        ),
        None => {
            "the account could not be stored after the console approved the login; see the server log"
                .to_owned()
        }
    }
}

/// Whether a poll failure is worth retrying: the console unreachable, or
/// answering 5xx/429. Everything else (wire drift, a refusal the protocol does
/// not model as a grant verdict) cannot improve by waiting.
fn is_transient_poll_failure(error: &auth::AuthError) -> bool {
    match error {
        auth::AuthError::Transport { .. } | auth::AuthError::Unavailable { .. } => true,
        auth::AuthError::Status { status, .. } => {
            status.is_server_error() || status.as_u16() == 429
        }
        _ => false,
    }
}

// ---------- Cursor account login ----------

const WORKBUDDY_LOGIN_POLL_MS: u64 = 500;
const WORKBUDDY_LOGIN_LIFETIME_SECS: i64 = 600;
const WORKBUDDY_LOGIN_BACKEND_MESSAGE: &str =
    "the WorkBuddy backend answered the login poll unexpectedly; see the server log";

#[derive(Clone)]
pub(super) struct WorkbuddyLogin {
    pub(super) client: Arc<workbuddy::Client>,
    pub(super) logins: workbuddy::WorkbuddyLogins,
}

struct WorkbuddyLoginPoll {
    session: Arc<workbuddy::login::Session>,
    client: Arc<workbuddy::Client>,
    provider: store::ProviderRow,
    build: crate::capabilities::workbuddy::Build,
    label: String,
    key_id: Option<i64>,
    group_ids: Vec<i64>,
    max_concurrency: Option<i32>,
    request_interval_ms: Option<i32>,
    /// Explicit request proxy only: persisted on the key after commit, never
    /// filled from the row so a re-login without a URL performs no DB write.
    proxy_url: Option<String>,
    /// The proxy the issuer exchange actually uses: the request URL, or a
    /// re-login's stored URL when the GUI withheld it.
    egress_proxy_url: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum WorkbuddyLoginError {
    #[error("provider {0} does not exist")]
    ProviderNotFound(i64),
    #[error("provider {0} is not a WorkBuddy provider")]
    NotWorkbuddyProvider(i64),
    #[error("key {0} does not exist on this provider or is not a WorkBuddy account")]
    KeyNotFound(i64),
    #[error("{0}")]
    Invalid(String),
    #[error("a key with label {0:?} already exists on this provider")]
    LabelConflict(String),
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

/// The poll cadence (plan §2.1.2: 500ms).
const CURSOR_LOGIN_POLL_MS: u64 = 500;

/// How long a login may wait for the browser (plan §2.1.2: 180s).
const CURSOR_LOGIN_LIFETIME_SECS: i64 = 180;

/// The fixed operator text for a device-policy refusal (403
/// `sign_in_policy_violation`); the vendor's words stay in the log.
const CURSOR_LOGIN_POLICY_MESSAGE: &str =
    "Cursor refused this sign-in under the account's device policy; ask the team admin";

/// The fixed operator text for an unexpected backend answer during the poll.
const CURSOR_LOGIN_BACKEND_MESSAGE: &str =
    "the Cursor backend answered the login poll unexpectedly; see the server log";

/// The wiring a Cursor login needs. Grouped so one `None` covers both, and
/// [`Admin::with_cursor_login`] is the single place that supplies them.
#[derive(Clone)]
pub(super) struct CursorLogin {
    pub(super) client: Arc<cursor::Client>,
    pub(super) logins: cursor::CursorLogins,
}

/// Everything one spawned Cursor login needs to reach its verdict.
struct CursorLoginPoll {
    session: Arc<cursor::login::Session>,
    client: Arc<cursor::Client>,
    provider: store::ProviderRow,
    label: String,
    group_ids: Vec<i64>,
    max_concurrency: Option<i32>,
    request_interval_ms: Option<i32>,
    /// Explicit request proxy only: persisted on the key after commit, never
    /// filled from the row so a re-login without a URL performs no DB write.
    proxy_url: Option<String>,
    /// The proxy the issuer exchange actually uses: the request URL, or a
    /// re-login's stored URL when the GUI withheld it.
    egress_proxy_url: Option<String>,
}

/// Why a Cursor login could not be started (404 / 400 / 409 / 500).
#[derive(Debug, thiserror::Error)]
pub enum CursorLoginError {
    #[error("provider {0} does not exist")]
    ProviderNotFound(i64),
    /// The provider does not speak the Cursor protocol.
    #[error("provider {provider_id} is not a Cursor provider (protocol {protocol:?})")]
    NotCursorProvider { provider_id: i64, protocol: String },
    /// A re-login named a row that is absent, or is not a Cursor account.
    #[error("key {0} does not exist on this provider or is not a Cursor account")]
    KeyNotFound(i64),
    #[error("{0}")]
    Invalid(String),
    #[error("a key with label {0:?} already exists on this provider")]
    LabelConflict(String),
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

/// Whether the login may mint Cursor tokens for this provider: its protocol
/// must be `cursor` (the base URL is not consulted — the Cursor backend origin
/// is fixed in code, not per provider).
fn ensure_cursor_provider(provider: &store::ProviderRow) -> Result<(), CursorLoginError> {
    if provider.protocol == "cursor" {
        return Ok(());
    }
    Err(CursorLoginError::NotCursorProvider {
        provider_id: provider.id,
        protocol: provider.protocol.clone(),
    })
}

// ---------- OpenAI Codex account login ----------

/// Ceiling on a login's lifetime. The issuer reports no grant lifetime, so the
/// session is bounded here (the Codex CLI waits the same 15 minutes).
const OPENAI_LOGIN_LIFETIME_SECS: i64 = 15 * 60;

/// Polls after which a login gives up even when the deadline is still ahead.
const OPENAI_LOGIN_MAX_POLLS: u32 = 120;

/// Added to the issuer's poll interval, so a clock that runs a little fast
/// never polls earlier than the issuer allows.
const OPENAI_LOGIN_POLL_MARGIN_SECS: u64 = 3;

/// The operator text for a device grant or code exchange the issuer refused.
const OPENAI_LOGIN_REJECTED_MESSAGE: &str =
    "OpenAI refused the login; start it again and re-enter the code";

/// The operator text for tokens that name no ChatGPT workspace.
const OPENAI_LOGIN_NO_WORKSPACE_MESSAGE: &str =
    "OpenAI's tokens did not identify a ChatGPT workspace, so this account cannot be used";

/// The operator text for a code exchange that failed without a refusal
/// (issuer unreachable or answering unusably); the approval is single-use, so
/// the login cannot retry it.
const OPENAI_LOGIN_EXCHANGE_MESSAGE: &str =
    "OpenAI approved the login but the token exchange failed; start it again";

/// Ceiling on the pause between polls, so a bogus issuer `interval` cannot
/// park the poller far past the grant.
const OPENAI_LOGIN_MAX_INTERVAL_SECS: u64 = 60;

/// Compare-and-swap attempts for a re-login's write.
const OPENAI_LOGIN_CAS_ATTEMPTS: usize = 2;

/// The operator text for an approved login that could not be stored.
const OPENAI_LOGIN_STORE_MESSAGE: &str =
    "the account could not be stored after OpenAI approved the login; see the server log";

/// `POST /api/openai-logins` body: the account to create, or (with `key_id`) the
/// existing account to re-authenticate.
#[derive(serde::Deserialize)]
pub struct OpenaiLoginRequest {
    /// The provider a new account belongs to. Ignored for a re-login, whose
    /// key row already names its provider.
    #[serde(default)]
    pub provider_id: Option<i64>,
    /// The label of the account a fresh login creates (ignored for a re-login).
    #[serde(default)]
    pub label: String,
    /// The existing `openai_oauth` key to replace the credential of.
    #[serde(default)]
    pub key_id: Option<i64>,
    /// Groups to attach to the new account (ignored for a re-login).
    #[serde(default)]
    pub group_ids: Vec<i64>,
    #[serde(default)]
    pub max_concurrency: Option<i32>,
    #[serde(default)]
    pub request_interval_ms: Option<i32>,
    /// Temporary egress proxy for this login's token exchange, also stored on
    /// the resulting key. Absent on a re-login reuses the key's existing proxy.
    #[serde(default)]
    pub proxy_url: Option<String>,
}

impl std::fmt::Debug for OpenaiLoginRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OpenaiLoginRequest")
            .field("provider_id", &self.provider_id)
            .field("label", &self.label)
            .field("key_id", &self.key_id)
            .field("group_ids", &self.group_ids)
            .field("max_concurrency", &self.max_concurrency)
            .field("request_interval_ms", &self.request_interval_ms)
            .field("request_interval_ms", &self.request_interval_ms)
            .field("proxy_url", &self.proxy_url.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// What a validated start request asks for.
#[derive(PartialEq, Eq)]
pub enum OpenaiLoginTarget {
    /// Create an account on `provider_id`.
    New {
        provider_id: i64,
        label: String,
        group_ids: Vec<i64>,
        max_concurrency: Option<i32>,
        request_interval_ms: Option<i32>,
        proxy_url: Option<String>,
    },
    /// Replace the credential of an existing account; its label, groups and
    /// cap stay as the key editor left them.
    Relogin {
        key_id: i64,
        proxy_url: Option<String>,
    },
}

impl std::fmt::Debug for OpenaiLoginTarget {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::New {
                provider_id,
                label,
                group_ids,
                max_concurrency,
                request_interval_ms,
                proxy_url,
            } => formatter
                .debug_struct("OpenaiLoginTarget::New")
                .field("provider_id", provider_id)
                .field("label", label)
                .field("group_ids", group_ids)
                .field("max_concurrency", max_concurrency)
                .field("request_interval_ms", request_interval_ms)
                .field("proxy_url", &proxy_url.as_ref().map(|_| "<redacted>"))
                .finish(),
            Self::Relogin { key_id, proxy_url } => formatter
                .debug_struct("OpenaiLoginTarget::Relogin")
                .field("key_id", key_id)
                .field("proxy_url", &proxy_url.as_ref().map(|_| "<redacted>"))
                .finish(),
        }
    }
}

impl OpenaiLoginRequest {
    /// Check the request's shape (no I/O): which of the two flows it asks for
    /// and that the inputs of that flow are usable.
    pub fn into_target(self) -> Result<OpenaiLoginTarget, OpenaiLoginError> {
        if let Some(url) = self.proxy_url.as_deref()
            && crate::upstream::ProxySpec::parse(url).is_err()
        {
            return Err(OpenaiLoginError::Invalid("proxy URL is invalid".to_owned()));
        }
        if let Some(key_id) = self.key_id {
            return Ok(OpenaiLoginTarget::Relogin {
                key_id,
                proxy_url: self.proxy_url,
            });
        }
        let Some(provider_id) = self.provider_id else {
            return Err(OpenaiLoginError::Invalid(
                "provider_id is required for a new login".to_owned(),
            ));
        };
        let label = self.label.trim();
        if label.is_empty() {
            return Err(OpenaiLoginError::Invalid(
                "label must not be empty".to_owned(),
            ));
        }
        if self.max_concurrency.is_some_and(|limit| limit <= 0) {
            return Err(OpenaiLoginError::Invalid(
                "max_concurrency must be positive".to_owned(),
            ));
        }
        if self
            .request_interval_ms
            .is_some_and(|interval| interval <= 0)
        {
            return Err(OpenaiLoginError::Invalid(
                "request_interval_ms must be positive".to_owned(),
            ));
        }
        Ok(OpenaiLoginTarget::New {
            provider_id,
            label: label.to_owned(),
            group_ids: self.group_ids,
            max_concurrency: self.max_concurrency,
            request_interval_ms: self.request_interval_ms,
            proxy_url: self.proxy_url,
        })
    }
}

/// What one issuer round told the poller, reduced to what the decision needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollObservation {
    /// Not approved yet.
    Pending,
    /// The issuer could not be reached or answered 5xx/429 (asking again can
    /// still work).
    Transient,
    /// The issuer refused the grant or the code (only a new login helps).
    Rejected,
}

/// The poller's next move.
#[derive(Debug, PartialEq, Eq)]
pub enum PollDecision {
    /// Wait and ask again.
    Continue,
    /// The grant ran out before the human approved it.
    Expire,
    /// End the login with this operator text.
    Fail(&'static str),
}

/// Classify an issuer failure for [`decide_poll`].
fn observe_openai_failure(error: &openai_auth::AuthError) -> PollObservation {
    if error.is_rejection() {
        PollObservation::Rejected
    } else {
        PollObservation::Transient
    }
}

/// The pause before each poll.
fn openai_poll_wait(interval: std::time::Duration) -> std::time::Duration {
    interval.min(std::time::Duration::from_secs(
        OPENAI_LOGIN_MAX_INTERVAL_SECS,
    )) + std::time::Duration::from_secs(OPENAI_LOGIN_POLL_MARGIN_SECS)
}

/// One poll result plus the clock decides what happens next. A refusal ends
/// the login; otherwise the deadline and the poll budget end it as expired.
fn decide_poll(
    observation: PollObservation,
    now: Timestamp,
    expires_at: Timestamp,
    polls: u32,
) -> PollDecision {
    if observation == PollObservation::Rejected {
        return PollDecision::Fail(OPENAI_LOGIN_REJECTED_MESSAGE);
    }
    if now >= expires_at || polls >= OPENAI_LOGIN_MAX_POLLS {
        return PollDecision::Expire;
    }
    PollDecision::Continue
}

/// The operator text for a failed code exchange.
fn openai_exchange_failure_message(error: &openai_auth::AuthError) -> &'static str {
    if error.is_rejection() {
        OPENAI_LOGIN_REJECTED_MESSAGE
    } else {
        OPENAI_LOGIN_EXCHANGE_MESSAGE
    }
}

/// The operator-facing reason an approved login could not be committed. Never
/// the raw error: a store failure's detail can quote the row, tokens included.
fn openai_commit_failure_message(error: &anyhow::Error) -> String {
    match error.downcast_ref::<store::LabelTaken>() {
        // The label passed the pre-check and was taken before the commit.
        Some(taken) => format!(
            "a key with label {:?} already exists on this provider; log in again with another label",
            taken.label
        ),
        None => OPENAI_LOGIN_STORE_MESSAGE.to_owned(),
    }
}

/// The wiring an OpenAI login needs: the stateless issuer client and the
/// process's session registry. Grouped so one `None` covers both, and
/// [`Admin::with_openai_login`] is the single place that supplies them.
#[derive(Clone)]
pub(super) struct OpenaiLogin {
    pub(super) client: Arc<openai_auth::Client>,
    pub(super) logins: openai_login::OpenaiLogins,
}

/// Everything one spawned OpenAI login needs to reach its verdict.
struct OpenaiLoginPoll {
    session: Arc<openai_login::Session>,
    client: Arc<openai_auth::Client>,
    provider: store::ProviderRow,
    /// The label of the key to create (ignored by a re-login).
    label: String,
    /// Groups to attach to a newly created key (ignored by a re-login).
    group_ids: Vec<i64>,
    max_concurrency: Option<i32>,
    request_interval_ms: Option<i32>,
    /// Explicit request proxy only: persisted on the key after commit, never
    /// filled from the row so a re-login without a URL performs no DB write.
    proxy_url: Option<String>,
    /// The proxy the issuer exchange actually uses: the request URL, or a
    /// re-login's stored URL when the GUI withheld it.
    egress_proxy_url: Option<String>,
}

/// Why an OpenAI login could not be started. The variants mirror the admin
/// API's status codes (404 / 400 / 409 / 500).
#[derive(Debug, thiserror::Error)]
pub enum OpenaiLoginError {
    /// No such provider row.
    #[error("provider {0} does not exist")]
    ProviderNotFound(i64),
    /// The provider does not speak the Responses protocol the Codex backend
    /// serves.
    #[error("provider {provider_id} is not an OpenAI Codex provider (protocol {protocol:?})")]
    NotOpenaiProvider { provider_id: i64, protocol: String },
    /// A re-login named a row that is absent, or is not an OpenAI account.
    #[error("key {0} does not exist or is not an OpenAI Codex account")]
    KeyNotFound(i64),
    /// Caller input: an empty label, a non-positive cap, an unknown group id.
    #[error("{0}")]
    Invalid(String),
    /// The label already names another key of this provider.
    #[error("a key with label {0:?} already exists on this provider")]
    LabelConflict(String),
    /// Wiring or storage failed. Never raised for caller input.
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

// ---------- ZCode ----------

const ZCODE_BACKEND_MESSAGE: &str =
    "the ZCode login service could not complete the login; see the server log";
const ZCODE_EXPIRED_MESSAGE: &str = "the ZCode login session expired; start a new login";
const ZCODE_COMMIT_MESSAGE: &str = "the ZCode account could not be stored; see the server log";
const ZCODE_LINK_MESSAGE: &str =
    "this ZCode account needs a linked BigModel account; log in with the linked account";
const ZCODE_TEAM_MESSAGE: &str = "no team project was available to select; see the server log";

/// Everything the spawned poller owns after the start request returns.
struct ZcodeLoginPoll {
    session: Arc<zcode_login::Session>,
    login_provider: LoginProvider,
    plan: Plan,
    provider: store::ProviderRow,
    label: String,
    key_id: Option<i64>,
    group_ids: Vec<i64>,
    max_concurrency: Option<i32>,
    request_interval_ms: Option<i32>,
    organization_id: Option<String>,
    project_id: Option<String>,
    product_id: Option<String>,
    proxy_url: Option<String>,
    egress_proxy_url: Option<String>,
}

impl Admin {
    /// Start a ZCode account login. Every row lookup and input check happens
    /// before the vendor is dialed: a rejected request leaves no session, key
    /// or background poller behind.
    pub async fn start_zcode_login(
        &self,
        target: ZcodeLoginTarget,
    ) -> Result<ZcodeLoginStarted, ZcodeLoginError> {
        let ZcodeLoginTarget {
            provider_id,
            login_provider,
            plan,
            organization_id,
            project_id,
            product_id,
            label,
            key_id,
            group_ids,
            max_concurrency,
            request_interval_ms,
            proxy_url,
        } = target;
        // Both roles are parsed here, before any network call: a malformed URL
        // must never reach the vendor client or a stored key.
        let _ = validate_login_proxy_url(proxy_url.as_deref())?;
        validate_team_scope(organization_id.as_deref(), project_id.as_deref())?;
        if max_concurrency.is_some_and(|limit| limit <= 0) {
            return Err(ZcodeLoginError::Invalid(
                "max_concurrency must be positive".to_owned(),
            ));
        }
        if request_interval_ms.is_some_and(|interval| interval <= 0) {
            return Err(ZcodeLoginError::Invalid(
                "request_interval_ms must be positive".to_owned(),
            ));
        }
        let Some(provider) = store::get_provider(&self.pool, provider_id).await? else {
            return Err(ZcodeLoginError::ProviderNotFound(provider_id));
        };
        ensure_zcode_provider(&provider)?;
        let (label, group_ids, egress_url, persist_url) = match key_id {
            Some(key_id) => {
                let keys = store::list_keys_by_ids(&self.pool, &[key_id]).await?;
                let Some(existing) = keys
                    .iter()
                    .find(|row| row.id == key_id && row.provider_id == provider_id)
                else {
                    return Err(ZcodeLoginError::KeyNotFound(key_id));
                };
                if existing.auth_kind != AuthKind::ZcodeOauth.as_str() {
                    return Err(ZcodeLoginError::KeyNotFound(key_id));
                }
                let choice =
                    resolve_login_proxy(proxy_url.as_deref(), existing.proxy_url.as_deref());
                (
                    existing.label.clone(),
                    Vec::new(),
                    choice.egress_url.map(str::to_owned),
                    choice.persist_url.map(str::to_owned),
                )
            }
            None => {
                let label = label.trim();
                if label.is_empty() {
                    return Err(ZcodeLoginError::Invalid(
                        "label must not be empty".to_owned(),
                    ));
                }
                let keys = store::list_provider_keys(&self.pool, provider_id).await?;
                if keys.iter().any(|row| row.label == label) {
                    return Err(ZcodeLoginError::LabelConflict(label.to_owned()));
                }
                if !store::key_groups_exist(&self.pool, &group_ids).await? {
                    return Err(ZcodeLoginError::Invalid("unknown group id".to_owned()));
                }
                (
                    label.to_owned(),
                    group_ids,
                    proxy_url.clone(),
                    proxy_url.clone(),
                )
            }
        };
        let egress_proxy = validate_login_proxy_url(egress_url.as_deref())?;
        let poll_token = zcode_auth::new_poll_token()
            .map_err(|error| ZcodeLoginError::Internal(anyhow::Error::new(error)))?;
        let init = zcode_auth::shared()
            .init(login_provider, &poll_token, egress_proxy.as_ref())
            .await
            .map_err(|error| ZcodeLoginError::Internal(anyhow::Error::new(error)))?;
        let authorize_url = init.authorize_url.clone();
        let (expires_in, poll_interval_sec) = (init.lifetime_secs, init.poll_interval_sec);
        let now = Timestamp::now();
        let (id, session) = zcode_login::shared().start(init, now);
        if let (Some(organization_id), Some(project_id)) =
            (organization_id.as_deref(), project_id.as_deref())
        {
            session.preset_selection(ZcodeTeamSelection {
                organization_id: organization_id.trim().to_owned(),
                project_id: project_id.trim().to_owned(),
                product_id: product_id.clone(),
            });
        }
        let poll = ZcodeLoginPoll {
            session,
            login_provider,
            plan,
            provider,
            label,
            key_id,
            group_ids,
            max_concurrency,
            request_interval_ms,
            organization_id,
            project_id,
            product_id,
            proxy_url: persist_url,
            egress_proxy_url: egress_url,
        };
        tokio::spawn(self.clone().drive_zcode_login(poll));
        Ok(ZcodeLoginStarted {
            session: id.to_string(),
            authorize_url,
            expires_in,
            poll_interval_sec,
        })
    }

    /// Drive one started login. The session's generation is captured once: a
    /// cancel invalidates it, so a poll that was in flight cannot commit.
    async fn drive_zcode_login(self, poll: ZcodeLoginPoll) {
        let session = Arc::clone(&poll.session);
        let generation = session.generation();
        let wait = std::time::Duration::from_secs(session.poll_interval_sec().clamp(1, 10));
        let egress = match validate_login_proxy_url(poll.egress_proxy_url.as_deref()) {
            Ok(proxy) => proxy,
            Err(_) => {
                session.fail(
                    ZCODE_BACKEND_MESSAGE.to_owned(),
                    generation,
                    Timestamp::now(),
                );
                return;
            }
        };
        let client = zcode_auth::shared();
        loop {
            tokio::time::sleep(wait).await;
            let now = Timestamp::now();
            let state = session.state();
            if state.is_terminal() {
                return;
            }
            if now >= session.expires_at() {
                session.expire(now);
                return;
            }
            if state == zcode_login::SessionState::NeedsSelection {
                continue;
            }
            if state == zcode_login::SessionState::Pending {
                let ready = match client
                    .poll(
                        session.flow_id(),
                        session.poll_token(),
                        poll.login_provider,
                        egress.as_ref(),
                    )
                    .await
                {
                    Ok(PollVerdict::Pending) => continue,
                    Ok(PollVerdict::Ready(ready)) => *ready,
                    Err(ZcodeAuthError::FlowExpired) => {
                        session.fail(ZCODE_EXPIRED_MESSAGE.to_owned(), generation, now);
                        return;
                    }
                    Err(error) => {
                        tracing::warn!(provider = %poll.provider.name, %error, "ZCode login poll failed");
                        session.fail(ZCODE_BACKEND_MESSAGE.to_owned(), generation, now);
                        return;
                    }
                };
                let ready = match self
                    .prepare_zcode_ready(&poll, ready, egress.as_ref())
                    .await
                {
                    Ok(ready) => ready,
                    Err(message) => {
                        session.fail(message.to_owned(), generation, Timestamp::now());
                        return;
                    }
                };
                let candidates = match self
                    .zcode_team_candidates(&poll, &ready, egress.as_ref())
                    .await
                {
                    Ok(candidates) => candidates,
                    Err(message) => {
                        session.fail(message.to_owned(), generation, Timestamp::now());
                        return;
                    }
                };
                if !session.set_ready(ready, candidates, poll.plan, generation) {
                    return;
                }
                continue;
            }
            // Ready (possibly after the team selection): take the material
            // once, then check the generation again before any database write.
            let Some(ready) = session.take_ready(generation) else {
                return;
            };
            if session.generation() != generation || session.state().is_terminal() {
                return;
            }
            let selection = session.selection();
            let verdict = match self
                .commit_zcode_login(&poll, &ready, selection.as_ref())
                .await
            {
                Ok(key_id) => zcode_login::SessionState::Succeeded { key_id },
                Err(error) => {
                    tracing::warn!(
                        provider = %poll.provider.name,
                        error = %format!("{error:#}"),
                        "ZCode account login could not be committed"
                    );
                    zcode_login::SessionState::Failed {
                        message: ZCODE_COMMIT_MESSAGE.to_owned(),
                    }
                }
            };
            session.finish(verdict, generation, Timestamp::now());
            return;
        }
    }

    /// The CN channel confirms the JWT against its own profile endpoint, and a
    /// paid CN plan needs a BigModel link bound to the same user.
    async fn prepare_zcode_ready(
        &self,
        poll: &ZcodeLoginPoll,
        mut ready: ReadyLogin,
        proxy: Option<&crate::upstream::ProxySpec>,
    ) -> Result<ReadyLogin, &'static str> {
        if poll.login_provider == LoginProvider::ZaiCn {
            let profile = zcode_auth::shared()
                .profile(&ready.zcode_jwt, proxy)
                .await
                .map_err(|error| {
                    tracing::warn!(%error, "ZCode CN profile lookup failed");
                    ZCODE_BACKEND_MESSAGE
                })?;
            if profile.user.account_id != ready.user.account_id {
                return Err(ZCODE_LINK_MESSAGE);
            }
            ready.user.email = ready.user.email.or(profile.user.email);
            ready.user.display_name = ready.user.display_name.or(profile.user.display_name);
            if ready.linked_bigmodel.is_none() {
                ready.linked_bigmodel = profile.linked_bigmodel;
            }
            if poll.plan != Plan::Start && ready.linked_bigmodel.is_none() {
                return Err(ZCODE_LINK_MESSAGE);
            }
        }
        Ok(ready)
    }

    async fn zcode_team_candidates(
        &self,
        poll: &ZcodeLoginPoll,
        ready: &ReadyLogin,
        proxy: Option<&crate::upstream::ProxySpec>,
    ) -> Result<Vec<ZcodeTeamCandidate>, &'static str> {
        if poll.plan != Plan::Team {
            return Ok(Vec::new());
        }
        zcode_auth::shared()
            .team_candidates(&ready.access_token, proxy)
            .await
            .map_err(|error| {
                tracing::warn!(provider = %poll.provider.name, %error, "ZCode team lookup failed");
                ZCODE_TEAM_MESSAGE
            })
    }

    /// A paid `zai_cn` account must persist the linked BigModel token: the
    /// ZCode login token cannot mint that account's PAT. Every other channel
    /// keeps the token the poll returned.
    fn persisted_zcode_access_token(
        login_provider: LoginProvider,
        plan: Plan,
        ready: &ReadyLogin,
    ) -> anyhow::Result<String> {
        if login_provider == LoginProvider::ZaiCn && plan != Plan::Start {
            Ok(ready
                .linked_bigmodel
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!(ZCODE_LINK_MESSAGE))?
                .access_token
                .clone())
        } else {
            Ok(ready.access_token.clone())
        }
    }

    /// Write the key once. A fresh login also attaches its groups; a re-login
    /// replaces only the credential row, using a bounded compare-and-swap.
    async fn commit_zcode_login(
        &self,
        poll: &ZcodeLoginPoll,
        ready: &ReadyLogin,
        selection: Option<&ZcodeTeamSelection>,
    ) -> anyhow::Result<i64> {
        let family = resolve_family(
            poll.login_provider,
            poll.plan,
            ready.linked_bigmodel.as_ref(),
        )
        .map_err(|error| match error {
            ZcodeError::MissingBigModelLink(_) => anyhow::anyhow!(ZCODE_LINK_MESSAGE),
            other => anyhow::Error::new(other),
        })?;
        let bundle = ZcodeOAuth {
            provider: poll.login_provider,
            family,
            plan: poll.plan,
            zcode_jwt: ready.zcode_jwt.clone(),
            access_token: Self::persisted_zcode_access_token(
                poll.login_provider,
                poll.plan,
                ready,
            )?,
            account_id: ready.user.account_id.clone(),
            refresh_token: ready.refresh_token.clone(),
            expires_at: ready.expires_at,
            email: ready.user.email.clone(),
            display_name: ready.user.display_name.clone(),
            organization_id: selection
                .map(|choice| choice.organization_id.clone())
                .or_else(|| poll.organization_id.clone()),
            project_id: selection
                .map(|choice| choice.project_id.clone())
                .or_else(|| poll.project_id.clone()),
            product_id: selection
                .and_then(|choice| choice.product_id.clone())
                .or_else(|| poll.product_id.clone()),
            api_key_id: None,
        };
        bundle.validate()?;
        let key_id = match poll.key_id {
            Some(key_id) => {
                self.replace_zcode_bundle(poll.provider.id, key_id, &bundle)
                    .await?;
                key_id
            }
            None => {
                let models = models_for(poll.plan)
                    .iter()
                    .map(|model| (*model).to_owned())
                    .collect();
                let key_id = bundle
                    .insert_provider_key(
                        &self.pool,
                        poll.provider.id,
                        &poll.label,
                        store::NewKeyExtras {
                            proxy_url: poll.proxy_url.as_deref(),
                            group_ids: None,
                            request_interval_ms: poll.request_interval_ms,
                            max_concurrency: poll.max_concurrency,
                            allowed_models: Some(models),
                        },
                    )
                    .await?;
                if !poll.group_ids.is_empty()
                    && let Err(error) = store::patch_provider_key(
                        &self.pool,
                        poll.provider.id,
                        key_id,
                        store::KeyPatch {
                            group_ids: Some(&poll.group_ids),
                            ..Default::default()
                        },
                    )
                    .await
                {
                    tracing::warn!(
                        key_id,
                        error = %format!("{error:#}"),
                        "ZCode login key was created, but attaching its groups failed"
                    );
                }
                key_id
            }
        };
        // The credential is committed: a cache refresh failure does not undo
        // it, and dispatch reads the row on the next miss.
        if let Err(error) = self.refresh_route_cache().await {
            tracing::warn!(
                key_id,
                error = %format!("{error:#}"),
                "route cache refresh after a ZCode login failed"
            );
        }
        self.activity.quota_refreshed();
        Ok(key_id)
    }

    async fn replace_zcode_bundle(
        &self,
        provider_id: i64,
        key_id: i64,
        bundle: &ZcodeOAuth,
    ) -> anyhow::Result<()> {
        for _ in 0..LOGIN_CAS_ATTEMPTS {
            let keys = store::list_keys_by_ids(&self.pool, &[key_id]).await?;
            let expected = keys
                .first()
                .and_then(|row| row.zcode_oauth())
                .ok_or_else(|| anyhow::anyhow!("ZCode account key no longer exists"))?;
            let old = serde_json::to_value(&expected)?;
            let new = serde_json::to_value(bundle)?;
            let written = sqlx::query(
                "UPDATE gateway_provider_keys SET oauth = $1
                 WHERE id = $2 AND provider_id = $3 AND auth_kind = 'zcode_oauth' AND oauth = $4",
            )
            .bind(new)
            .bind(key_id)
            .bind(provider_id)
            .bind(old)
            .execute(&self.pool)
            .await?;
            if written.rows_affected() == 1 {
                return Ok(());
            }
            tracing::warn!(
                key_id,
                "ZCode login write lost the compare-and-swap; rereading the row"
            );
        }
        anyhow::bail!("ZCode account key changed while the login was completing")
    }

    pub fn zcode_login_status(&self, session: &str) -> anyhow::Result<Option<ZcodeLoginStatus>> {
        let id = Uuid::parse_str(session).map_err(|_| anyhow::anyhow!("invalid login session"))?;
        Ok(zcode_login::shared().status(&id, Timestamp::now()))
    }

    pub fn cancel_zcode_login(&self, session: &str) -> anyhow::Result<bool> {
        let id = Uuid::parse_str(session).map_err(|_| anyhow::anyhow!("invalid login session"))?;
        Ok(zcode_login::shared().cancel(&id, Timestamp::now()))
    }

    pub fn select_zcode_team(
        &self,
        session: &str,
        selection: ZcodeTeamSelection,
    ) -> anyhow::Result<ZcodeSelectOutcome> {
        let id = Uuid::parse_str(session).map_err(|_| anyhow::anyhow!("invalid login session"))?;
        let logins = zcode_login::shared();
        let Some(current) = logins.get(&id, Timestamp::now()) else {
            return Ok(ZcodeSelectOutcome::NotFound);
        };
        Ok(if current.select(selection, current.generation()) {
            ZcodeSelectOutcome::Selected
        } else {
            ZcodeSelectOutcome::NotSelectable
        })
    }
}

fn ensure_zcode_provider(provider: &store::ProviderRow) -> Result<(), ZcodeLoginError> {
    if provider.name.starts_with("zcode-") && provider.protocol == "anthropic_messages" {
        return Ok(());
    }
    Err(ZcodeLoginError::NotZcodeProvider {
        provider_id: provider.id,
        name: provider.name.clone(),
        protocol: provider.protocol.clone(),
    })
}

fn validate_login_proxy_url(
    url: Option<&str>,
) -> Result<Option<crate::upstream::ProxySpec>, ZcodeLoginError> {
    match url {
        Some(url) => crate::upstream::ProxySpec::parse(url)
            .map(Some)
            .map_err(|_| ZcodeLoginError::Invalid("invalid proxy url".to_owned())),
        None => Ok(None),
    }
}

fn validate_team_scope(
    organization_id: Option<&str>,
    project_id: Option<&str>,
) -> Result<(), ZcodeLoginError> {
    let organization = organization_id.map(str::trim).filter(|id| !id.is_empty());
    let project = project_id.map(str::trim).filter(|id| !id.is_empty());
    if organization.is_some() != project.is_some() {
        return Err(ZcodeLoginError::Invalid(
            "organization_id and project_id must be supplied together".to_owned(),
        ));
    }
    Ok(())
}
