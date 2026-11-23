//! Lazy, single-flight bearer resolution for Antigravity OAuth accounts.

use std::sync::Arc;

use dashmap::DashMap;
use jiff::Timestamp;
use sqlx::PgPool;
use tokio::sync::Mutex;

use crate::antigravity::AntigravityOAuth;
use crate::antigravity::auth::AuthError;
use crate::antigravity::auth::Client;
use crate::store;
use crate::upstream::ProxySpec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AntigravityTokenError {
    Missing,
    Expired,
    Store,
    Transport,
    Client,
}

impl std::fmt::Display for AntigravityTokenError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Missing => "the Antigravity account has no usable stored credential",
            Self::Expired => "the Antigravity account's grant was refused; log in again",
            Self::Store => "the Antigravity account's stored credential could not be read",
            Self::Transport => "the Antigravity authentication service could not be reached",
            Self::Client => "the Antigravity authentication service returned no usable token",
        })
    }
}

impl std::error::Error for AntigravityTokenError {}

pub type AntigravityBearer = Arc<AntigravityOAuth>;

pub struct AntigravityTokens {
    client: Arc<Client>,
    bundles: DashMap<i64, AntigravityBearer>,
    dead: DashMap<i64, ()>,
    gates: DashMap<i64, Arc<Mutex<()>>>,
}

impl AntigravityTokens {
    #[must_use]
    pub fn new(client: Arc<Client>) -> Self {
        Self {
            client,
            bundles: DashMap::new(),
            dead: DashMap::new(),
            gates: DashMap::new(),
        }
    }

    pub async fn resolve(
        &self,
        pool: &PgPool,
        key_id: i64,
        proxy: Option<&ProxySpec>,
    ) -> Result<AntigravityBearer, AntigravityTokenError> {
        if self.dead.contains_key(&key_id) {
            return Err(AntigravityTokenError::Expired);
        }
        if let Some(bundle) = self.bundles.get(&key_id)
            && bundle.fresh_for(Timestamp::now())
        {
            return Ok(Arc::clone(bundle.value()));
        }
        let gate = self
            .gates
            .entry(key_id)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone();
        let _guard = gate.lock().await;
        if self.dead.contains_key(&key_id) {
            return Err(AntigravityTokenError::Expired);
        }
        let stored = match store::antigravity_oauth(pool, key_id).await {
            Ok(Some(bundle)) => bundle,
            Ok(None) => return Err(AntigravityTokenError::Missing),
            Err(error) => {
                tracing::warn!(key_id, error = %format!("{error:#}"), "Antigravity credential read failed");
                return Err(AntigravityTokenError::Store);
            }
        };
        if stored.fresh_for(Timestamp::now()) {
            return Ok(self.adopt(key_id, stored));
        }
        let next = match self
            .client
            .refresh(
                &stored.refresh_token,
                stored.client_kind,
                proxy,
                Timestamp::now(),
            )
            .await
        {
            Ok(tokens) => AntigravityOAuth {
                access_token: tokens.access_token,
                refresh_token: tokens.refresh_token,
                expires_at: tokens.expires_at,
                client_kind: stored.client_kind,
                email: stored.email.clone(),
                project_id: stored.project_id.clone(),
                tier: stored.tier.clone(),
            },
            Err(AuthError::Status(_)) | Err(AuthError::Protocol) => {
                self.dead.insert(key_id, ());
                self.bundles.remove(&key_id);
                return Err(AntigravityTokenError::Expired);
            }
            Err(AuthError::Transport) => return Err(AntigravityTokenError::Transport),
        };
        match store::replace_antigravity_oauth(pool, key_id, &stored, &next).await {
            Ok(true) => Ok(self.adopt(key_id, next)),
            Ok(false) => {
                let latest = store::antigravity_oauth(pool, key_id)
                    .await
                    .map_err(|_| AntigravityTokenError::Store)?
                    .ok_or(AntigravityTokenError::Missing)?;
                Ok(self.adopt(key_id, latest))
            }
            Err(error) => {
                tracing::warn!(key_id, error = %format!("{error:#}"), "Antigravity credential write failed; serving refreshed token");
                Ok(self.adopt(key_id, next))
            }
        }
    }

    pub fn adopt(&self, key_id: i64, bundle: AntigravityOAuth) -> AntigravityBearer {
        let bundle = Arc::new(bundle);
        self.dead.remove(&key_id);
        self.bundles.insert(key_id, Arc::clone(&bundle));
        bundle
    }

    pub fn forget(&self, key_id: i64) {
        self.bundles.remove(&key_id);
        self.dead.remove(&key_id);
    }
}
