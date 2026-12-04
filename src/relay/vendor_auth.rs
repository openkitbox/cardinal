//! Vendor-specific auth headers and request-body wrappers.

use crate::opencode::OpencodeOAuth;
use crate::protocol::{self, ProtocolError};
use crate::upstream::cursor_tokens::CursorBearer;
use crate::upstream::zcode_tokens::ZcodeBearer;
pub(super) fn wrap_antigravity_body(
    prepared: protocol::Prepared,
    bundle: Option<&crate::antigravity::AntigravityOAuth>,
    request_id: &str,
    target_model: &str,
) -> Result<protocol::Prepared, ProtocolError> {
    match bundle {
        Some(bundle) => crate::antigravity::wire::wrap_request(
            prepared,
            &bundle.project_id,
            request_id,
            target_model,
        ),
        None => Ok(prepared),
    }
}

/// The Cursor Run's auth headers: the resolved bearer plus, for a team
/// account, the team the console bound the login to.
pub(super) fn cursor_auth_headers(bearer: &CursorBearer) -> Vec<(&'static str, String)> {
    let mut headers = vec![("authorization", format!("Bearer {}", bearer.access_token()))];
    if let Some(team_id) = bearer.team_id() {
        headers.push(("x-cursor-team-id", team_id.to_owned()));
    }
    headers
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
