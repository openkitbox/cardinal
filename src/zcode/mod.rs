//! Pure ZCode account credentials and decisions.
//!
//! This module owns the persisted bundle shape and the decisions derived from a
//! login provider and plan (upstream family, API-key name, model whitelist). It
//! performs no vendor HTTP, DB access, GUI work, or process-global caching.

pub mod auth;
pub(crate) mod exchange;
pub mod login;

use jiff::Timestamp;
use thiserror::Error;

/// The login channel that started a ZCode account session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginProvider {
    /// Z.ai Global.
    Zai,
    /// BigModel (Zhipu) domestic account.
    Bigmodel,
    /// The z.ai China login channel.
    ZaiCn,
}

impl LoginProvider {
    /// The spelling used by the OAuth bundle and admin request.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zai => "zai",
            Self::Bigmodel => "bigmodel",
            Self::ZaiCn => "zai_cn",
        }
    }

    /// Parse the wire spelling; unknown channels fail closed.
    pub fn parse(value: &str) -> Result<Self, ZcodeError> {
        match value {
            "zai" => Ok(Self::Zai),
            "bigmodel" => Ok(Self::Bigmodel),
            "zai_cn" => Ok(Self::ZaiCn),
            _ => Err(ZcodeError::UnknownProvider(value.to_owned())),
        }
    }
}

/// The upstream family a ZCode account dispatches to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    /// `https://api.z.ai/api/anthropic`.
    Zai,
    /// `https://open.bigmodel.cn/api/anthropic`, also used by Start Plan.
    Bigmodel,
}

impl Family {
    /// The spelling used by the OAuth bundle.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zai => "zai",
            Self::Bigmodel => "bigmodel",
        }
    }
}

/// The Coding Plan purchased on a ZCode account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Plan {
    /// Personal Coding Plan, authenticated with a short-lived PAT.
    Individual,
    /// Team Coding Plan, additionally scoped to an organization and project.
    Team,
    /// Start Plan, authenticated with the ZCode JWT alone.
    Start,
}

impl Plan {
    /// The spelling used by the OAuth bundle and admin request.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Individual => "individual",
            Self::Team => "team",
            Self::Start => "start",
        }
    }

    /// Parse the wire spelling; unknown plans fail closed.
    pub fn parse(value: &str) -> Result<Self, ZcodeError> {
        match value {
            "individual" => Ok(Self::Individual),
            "team" => Ok(Self::Team),
            "start" => Ok(Self::Start),
            _ => Err(ZcodeError::UnknownPlan(value.to_owned())),
        }
    }
}

/// Why a ZCode decision could not be made.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ZcodeError {
    /// The login provider is not one of the three known channels.
    #[error("unknown ZCode login provider {0:?}")]
    UnknownProvider(String),
    /// The plan is not one of the three known Coding Plans.
    #[error("unknown ZCode plan {0:?}")]
    UnknownPlan(String),
    /// A paid z.ai China account has no linked BigModel material.
    #[error("zai_cn {0:?} plan requires a linked BigModel account")]
    MissingBigModelLink(Plan),
    /// A required credential or identity field was blank.
    #[error("ZCode OAuth {0} must not be empty")]
    EmptyField(&'static str),
    /// A team account was submitted without its organization and project.
    #[error("a ZCode team account requires organization_id and project_id")]
    MissingTeamScope,
}

/// The BigModel account linked to a paid `zai_cn` login.
///
/// The link is only ever passed in by the login orchestration layer; this module
/// neither fetches nor stores it.
#[derive(Clone, PartialEq, Eq)]
pub struct BigModelLink {
    /// The linked BigModel customer id.
    pub customer_id: String,
    /// The linked BigModel access token, used to derive a PAT.
    pub access_token: String,
}

impl std::fmt::Debug for BigModelLink {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BigModelLink")
            .field("customer_id", &self.customer_id)
            .field("access_token", &"<redacted>")
            .finish()
    }
}

/// One ZCode account's persisted OAuth bundle.
///
/// `zcode_jwt`, `access_token` and `refresh_token` are secrets; Debug redacts
/// all three because this value travels through logs and error paths.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ZcodeOAuth {
    /// Login channel, one of `zai`, `bigmodel`, `zai_cn`.
    pub provider: LoginProvider,
    /// Upstream family the account dispatches to.
    pub family: Family,
    /// Purchased Coding Plan.
    pub plan: Plan,
    /// The ZCode-issued JWT, used directly on Start Plan.
    pub zcode_jwt: String,
    /// Login access token used to derive a short-lived PAT on paid plans.
    pub access_token: String,
    /// Stable ZCode account id.
    pub account_id: String,
    /// Refresh token when the login channel issues one.
    pub refresh_token: Option<String>,
    /// Expiry of `access_token`, when the login channel reports one.
    pub expires_at: Option<Timestamp>,
    /// Account email (display only).
    pub email: Option<String>,
    /// Account display name (display only).
    pub display_name: Option<String>,
    /// Team organization id.
    pub organization_id: Option<String>,
    /// Team project id.
    pub project_id: Option<String>,
    /// Subscribe product id reported by the team subscription endpoint.
    pub product_id: Option<String>,
    /// Dedicated API key id used to mint PATs.
    pub api_key_id: Option<String>,
}

impl ZcodeOAuth {
    /// Reject a bundle that cannot dispatch: blank identity/token fields or a
    /// team account without its organization and project scope.
    pub fn validate(&self) -> Result<(), ZcodeError> {
        non_empty("zcode_jwt", &self.zcode_jwt)?;
        non_empty("access_token", &self.access_token)?;
        non_empty("account_id", &self.account_id)?;
        if self.plan == Plan::Team
            && (self
                .organization_id
                .as_deref()
                .is_none_or(|id| id.trim().is_empty())
                || self
                    .project_id
                    .as_deref()
                    .is_none_or(|id| id.trim().is_empty()))
        {
            return Err(ZcodeError::MissingTeamScope);
        }
        Ok(())
    }
}

impl std::fmt::Debug for ZcodeOAuth {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ZcodeOAuth")
            .field("provider", &self.provider)
            .field("family", &self.family)
            .field("plan", &self.plan)
            .field("zcode_jwt", &"<redacted>")
            .field("access_token", &"<redacted>")
            .field("account_id", &self.account_id)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("expires_at", &self.expires_at)
            .field("email", &self.email)
            .field("display_name", &self.display_name)
            .field("organization_id", &self.organization_id)
            .field("project_id", &self.project_id)
            .field("product_id", &self.product_id)
            .field("api_key_id", &self.api_key_id)
            .finish()
    }
}

fn non_empty(field: &'static str, value: &str) -> Result<(), ZcodeError> {
    if value.trim().is_empty() {
        Err(ZcodeError::EmptyField(field))
    } else {
        Ok(())
    }
}

/// Resolve the upstream family for a login channel and plan.
///
/// `zai_cn` paid plans only dispatch through a linked BigModel account; without
/// that link there is no PAT to mint and the decision fails instead of guessing.
/// Every Start Plan channel dispatches to the shared BigModel-family endpoint.
#[must_use = "the family decision must not be discarded"]
pub fn resolve_family(
    provider: LoginProvider,
    plan: Plan,
    linked_bigmodel: Option<&BigModelLink>,
) -> Result<Family, ZcodeError> {
    match (provider, plan) {
        (LoginProvider::Zai, Plan::Individual | Plan::Team) => Ok(Family::Zai),
        (LoginProvider::Bigmodel, Plan::Individual | Plan::Team) => Ok(Family::Bigmodel),
        (LoginProvider::ZaiCn, Plan::Individual | Plan::Team) => {
            if linked_bigmodel.is_some() {
                Ok(Family::Bigmodel)
            } else {
                Err(ZcodeError::MissingBigModelLink(plan))
            }
        }
        (LoginProvider::Zai | LoginProvider::Bigmodel | LoginProvider::ZaiCn, Plan::Start) => {
            Ok(Family::Bigmodel)
        }
    }
}

/// Vendor name of the dedicated API key minted for a paid plan.
///
/// Start Plan authenticates with the JWT and needs no API key at all.
#[must_use]
pub const fn api_key_name(plan: Plan) -> Option<&'static str> {
    match plan {
        Plan::Individual => Some("zcode-api-key"),
        Plan::Team => Some("zcode-team-api-key"),
        Plan::Start => None,
    }
}

/// `usageScene` sent when creating or looking up the dedicated API key.
pub const USAGE_SCENE: i32 = 1;

/// Built-in model whitelist for a plan, in the order the vendor lists them.
#[must_use]
pub const fn models_for(plan: Plan) -> &'static [&'static str] {
    match plan {
        Plan::Individual | Plan::Team => &["GLM-5.4", "GLM-5.3", "GLM-5.3-Flash"],
        Plan::Start => &["GLM-5.4", "GLM-5.3-Flash", "GLM-5.2", "GLM-5-Turbo"],
    }
}
