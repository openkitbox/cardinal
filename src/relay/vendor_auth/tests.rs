use super::{Auth, ModelSession, cursor_headers};
use crate::providers::{AuthScheme, AuthSchemeMaterial};
use crate::relay::dialects;

const FORWARDED: &str = "Client_01:a-Z";

#[test]
fn generic_inference_keeps_auth_and_adds_only_the_selected_wire_header() {
    let auth = Auth::Static(AuthSchemeMaterial::new(AuthScheme::Bearer, "fake-token"));
    for forwarded in [None, Some(FORWARDED)] {
        let mut expected = vec![("authorization", "Bearer fake-token".to_owned())];
        if let Some(id) = forwarded {
            expected.push(("x-session-id", id.to_owned()));
        }
        assert_eq!(
            auth.headers(
                "https://example.com/v1/chat/completions",
                ModelSession {
                    body_seed: None,
                    explicit_key: Some("scoped-digest"),
                    forwarded,
                }
            ),
            expected
        );
    }
}

#[test]
fn cursor_inference_keeps_team_and_session_when_bearer_changes() {
    for (token, expected_auth) in [("old", "Bearer old"), ("refreshed", "Bearer refreshed")] {
        assert_eq!(
            cursor_headers(token, Some("fake-team"), Some(FORWARDED)),
            [
                ("authorization", expected_auth.to_owned()),
                ("x-cursor-team-id", "fake-team".to_owned()),
                ("x-session-id", FORWARDED.to_owned()),
            ]
        );
    }
    assert_eq!(
        cursor_headers("refreshed", None, None),
        [("authorization", "Bearer refreshed".to_owned()),]
    );
}

#[test]
fn opencode_native_identity_still_uses_the_body_seed() {
    let auth = Auth::Static(AuthSchemeMaterial::new(AuthScheme::Bearer, "fake-token"));
    let seed = "legacy body seed";
    let headers = auth.headers(
        "https://opencode.ai/zen/v1/chat/completions",
        ModelSession {
            body_seed: Some(seed),
            explicit_key: Some("scoped-digest"),
            forwarded: Some(FORWARDED),
        },
    );
    let legacy = dialects::opencode_headers(seed);
    let native = |headers: Vec<(&str, String)>| {
        headers
            .into_iter()
            .find(|(name, _)| *name == "x-opencode-session")
            .expect("OpenCode native session")
            .1
    };
    assert_eq!(native(headers), native(legacy));
}
