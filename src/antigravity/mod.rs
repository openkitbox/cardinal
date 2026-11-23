//! Antigravity account credentials and pure token-bundle decisions.

use jiff::SignedDuration;
use jiff::Timestamp;

pub mod auth;
pub mod cloudcode;
pub mod wire;

/// OAuth client family used by the official Antigravity clients.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientKind {
    Personal,
    Business,
}

/// The persisted Antigravity Google OAuth credential.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AntigravityOAuth {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_at: Timestamp,
    pub client_kind: ClientKind,
    pub email: Option<String>,
    pub project_id: String,
    pub tier: Option<String>,
}

impl AntigravityOAuth {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.access_token.trim().is_empty(),
            "Antigravity access_token must not be empty"
        );
        validate_refresh_token(&self.refresh_token)?;
        anyhow::ensure!(
            !self.project_id.trim().is_empty(),
            "Antigravity project_id must not be empty"
        );
        anyhow::ensure!(
            self.expires_at <= Timestamp::now() + SignedDuration::from_hours(24 * 730),
            "Antigravity expires_at is too far in the future"
        );
        Ok(())
    }

    #[must_use]
    pub fn fresh_for(&self, now: Timestamp) -> bool {
        self.expires_at - now > SignedDuration::from_secs(600)
    }
}

impl std::fmt::Debug for AntigravityOAuth {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AntigravityOAuth")
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("client_kind", &self.client_kind)
            .field("email", &self.email)
            .field("project_id", &"<redacted>")
            .field("tier", &self.tier)
            .finish()
    }
}

/// The first-stage import accepts the Google refresh-token shape only.
pub fn validate_refresh_token(refresh_token: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        refresh_token.starts_with("1//") && refresh_token.len() > 4,
        "Antigravity refresh_token is invalid"
    );
    Ok(())
}
