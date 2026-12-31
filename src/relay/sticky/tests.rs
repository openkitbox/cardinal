use std::sync::Arc;
use std::time::Instant;

use jiff::Timestamp;
use serde_json::{Value, json};

use super::{Pin, SessionKeys, SessionScope, promote};
use crate::capabilities::codex;
use crate::openai::OpenaiOAuth;
use crate::openai_tier::OpenAiServiceTier;
use crate::relay::candidates::expand_direct;
use crate::relay::dialects::conversation_seed;
use crate::relay::vendor_auth::{Auth, ModelSession};
use crate::store::{ProviderKeyRow, ProviderRow};
use crate::upstream::codex_version::CodexClientVersion;

#[test]
fn sticky_promotion_preserves_alignment_and_candidate_boundaries() {
    let provider = ProviderRow {
        id: 1,
        name: "mock".into(),
        protocol: "openai_chat".into(),
        base_url: "https://example.com".into(),
        auth_scheme: "bearer".into(),
        enabled: true,
        dns: Default::default(),
    };
    let keys = (1..=4)
        .map(|id| {
            Arc::new(ProviderKeyRow {
                id,
                provider_id: provider.id,
                label: format!("mock-{id}"),
                api_key: Some("mock-token".into()),
                enabled: true,
                position: 0,
                max_concurrency: None,
                request_interval_ms: None,
                ignore_errors: false,
                models: None,
                allowed_models: None,
                auth_kind: "static".into(),
                oauth: None,
                archived_at: None,
                proxy_url: None,
            })
        })
        .collect();
    let (mut candidates, _) = expand_direct(provider, keys, "model");
    candidates[3].fallback = true;
    let pin = |key_id| Pin {
        key_id,
        upstream_model: "model".into(),
        service_tier: OpenAiServiceTier::Standard,
        last_seen: Instant::now(),
    };
    let mut reasons = ["first", "second", "exhausted", "fallback"].map(str::to_owned);
    // Use distinct synthetic deadline inputs so a missed rotation is visible.
    let deadline = Some(Timestamp::UNIX_EPOCH);
    let mut deadlines = [None, deadline, deadline, None];
    let exhausted = [false, false, true, false];
    for (pin_id, why) in [(3, "spent"), (4, "fallback"), (2, "hit")] {
        assert_eq!(
            promote(
                &mut candidates,
                &mut reasons,
                &mut deadlines,
                &exhausted,
                Some(&pin(pin_id)),
                true,
            ),
            why
        );
        let ids: Vec<_> = candidates
            .iter()
            .map(|candidate| candidate.key.id)
            .collect();
        if why == "hit" {
            assert_eq!(ids, [2, 1, 3, 4]);
            assert_eq!(reasons, ["second", "first", "exhausted", "fallback"]);
            assert_eq!(deadlines, [deadline, None, deadline, None]);
        } else {
            assert_eq!(ids, [1, 2, 3, 4]);
            assert_eq!(reasons, ["first", "second", "exhausted", "fallback"]);
            assert_eq!(deadlines, [None, deadline, deadline, None]);
        }
    }
}

fn user_message(text: &str) -> Value {
    json!({"messages": [{"role": "user", "content": text}]})
}

#[test]
fn explicit_session_keys_match_legacy_digests() {
    let body = user_message("first user item");
    let alias = SessionScope::Alias("provider/model");
    let direct = SessionScope::Direct("provider/model");
    for (scope, caller, expected) in [
        (
            alias,
            Some(-17),
            "a9bc079a59ece721889564c41d4e9b7ab493e23c6d64dd58375c07b565d32a9c",
        ),
        (
            direct,
            Some(-17),
            "5899f13b2a284ed7a8d5005738f8abe9f3c5aa2d5c182d49cb699b78425faf3d",
        ),
        (
            alias,
            None,
            "4d2cb058ce2e6d91ed07d166b966bab9c1265f9cc0e856bf2f8e9e62cae70520",
        ),
        (
            direct,
            None,
            "33b4f8d485550d21d57ca00080d6643bb8f6ef217cad8eb55e066ea91fb8c369",
        ),
    ] {
        let keys = SessionKeys::derive(scope, caller, Some("explicit-会话"), &body, true);
        assert_eq!(keys.explicit(), Some(expected));
        assert_eq!(keys.pin(), Some(expected));
    }
}

#[test]
fn body_fallback_pin_matches_legacy_digest() {
    // The legacy prefix covers 1024 characters, not 1024 UTF-8 bytes.
    let body = json!({"input": "界".repeat(1024)});
    let expected = "fb06482f88e9c0d26e5986551b7d4551e8a7d10f654c805b86ff57eb2f895c52";
    for scope in [
        SessionScope::Alias("provider/model"),
        SessionScope::Direct("provider/model"),
    ] {
        let keys = SessionKeys::derive(scope, Some(-17), None, &body, true);
        assert_eq!(keys.explicit(), None);
        assert_eq!(keys.pin(), Some(expected));
    }
}

fn account() -> OpenaiOAuth {
    OpenaiOAuth {
        access_token: "mock-token".into(),
        refresh_token: "mock-refresh".into(),
        expires_at: jiff::Timestamp::UNIX_EPOCH,
        account_id: "mock-workspace".into(),
        email: None,
        plan_type: None,
    }
}

fn codex_identity(headers: &[(&str, String)]) -> String {
    let value = |name| {
        headers
            .iter()
            .find_map(|(key, value)| (*key == name).then_some(value))
            .expect("native Codex header")
    };
    assert_eq!(value("session_id"), value("conversation_id"));
    uuid::Uuid::parse_str(value("session_id")).expect("Codex native identity is a UUID");
    value("session_id").clone()
}

fn native_identity(
    scope: SessionScope<'_>,
    caller: Option<i64>,
    explicit: Option<&str>,
    body: &Value,
) -> String {
    let unpinned = SessionKeys::derive(scope, caller, explicit, body, false);
    let pinned = SessionKeys::derive(scope, caller, explicit, body, true);
    assert!(
        unpinned.pin().is_none(),
        "disabled sticky must not derive an account pin"
    );
    if explicit.is_some() {
        assert_eq!(
            unpinned.explicit(),
            pinned.pin(),
            "Codex uses the same scoped identity as sticky"
        );
    }
    let auth = Auth::Codex(account().into(), CodexClientVersion::new().current());
    let body_seed = conversation_seed(body);
    codex_identity(&auth.headers(
        "https://chatgpt.com/backend-api/codex/responses",
        ModelSession {
            body_seed: Some(&body_seed),
            explicit_key: unpinned.explicit(),
            forwarded: explicit,
        },
    ))
}

#[test]
fn codex_native_identity_is_stable_when_the_explicit_session_rebuilds_its_body() {
    let first = user_message("first user item");
    let rebuilt = user_message("rebuilt first user item");
    let scope = SessionScope::Alias("route");
    let identity = native_identity(scope, Some(17), Some("explicit"), &first);
    assert_eq!(
        identity,
        native_identity(scope, Some(17), Some("explicit"), &rebuilt)
    );
    for (scope, caller, session) in [
        (SessionScope::Alias("other"), Some(17), "explicit"),
        (scope, Some(18), "explicit"),
        (scope, Some(17), "other"),
        (scope, None, "explicit"),
    ] {
        assert_ne!(
            identity,
            native_identity(scope, caller, Some(session), &first)
        );
    }
}

#[test]
fn codex_explicit_identity_separates_alias_from_same_named_direct_model() {
    let body = user_message("first user item");
    let name = "provider/model";
    let alias = SessionScope::Alias(name);
    let direct = SessionScope::Direct(name);
    assert_ne!(
        native_identity(alias, Some(17), Some("explicit"), &body),
        native_identity(direct, Some(17), Some("explicit"), &body),
        "an alias and a direct model with the same name must not share a session"
    );
}

#[test]
fn codex_without_explicit_identity_retains_the_original_body_uuid() {
    let body = user_message("first user item");
    assert_eq!(
        native_identity(SessionScope::Alias("route"), Some(17), None, &body),
        codex_identity(&codex::headers(
            &account(),
            Some(&conversation_seed(&body)),
            "0.0.0"
        ))
    );
}
