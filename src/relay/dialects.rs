//! Vendor Chat-wire dialects — the per-candidate body adaptations one upstream
//! needs and its siblings must not see.
//!
//! Two dialects today, both Chat-wire and both candidate-scoped (the client's
//! own tree is never touched): GLM wants inline images as bare base64 — a pure
//! string rewrite the protocol kernels apply at wire-render time
//! (`StripDataUris` in `crate::protocol`), so no copy of the tree exists
//! anywhere — and a DeepSeek model requires a calling assistant turn to be
//! followed straight away by its tool results plus a levelled
//! `reasoning_content` history, both edited in place on at most one owned
//! copy. [`ChatFixups`] is the once-per-candidate decision the relay honors on
//! both prepare paths; the undesired-field list
//! ([`vendor_thinking_off_fields`]) rides the prepare skip list instead.

use super::dispatch::RawChatPayload;
use crate::capabilities;
use crate::protocol::ProtocolId;
use serde::de;
use serde_json::Value;
use serde_json::value::RawValue;

/// The upstream speaks GLM (Zhipu). The provider NAME is user-chosen (e.g.
/// "智谱") so it cannot be relied on alone — the wire endpoint is the factual
/// identity: `bigmodel.cn` (open.bigmodel.cn incl. /api/coding/paas) or `z.ai`
/// (Zhipu's international brand, same GLM models and thinking API).
pub(super) fn is_glm_upstream(name: &str, base_url: &str) -> bool {
    if capabilities::provider_kind(name).0 == "glm" {
        return true;
    }
    let Ok(url) = reqwest::Url::parse(base_url) else {
        return false;
    };
    url.host_str().is_some_and(|host| {
        ["bigmodel.cn", "z.ai"]
            .iter()
            .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")))
    })
}

/// The OpenCode release the gateway claims to be toward OpenCode's own
/// gateway: Zen's free tier turns away anything
/// older than 1.18.0 (426), and the version rides the User-Agent OpenCode
/// itself sends.
const OPENCODE_VERSION: &str = "1.18.34";

/// The endpoint is OpenCode's gateway (Zen or Go). The provider name is
/// user-chosen, so the wire host is the factual identity (same rule as
/// `is_glm_upstream`). Shared with the login flow, which only mints console
/// tokens for this host too.
pub(crate) fn is_opencode_upstream(endpoint: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(endpoint) else {
        return false;
    };
    url.host_str()
        .is_some_and(|host| host == "opencode.ai" || host.ends_with(".opencode.ai"))
}

/// The headers OpenCode's gateway requires of every request, sent as OpenCode
/// itself sends them (mirroring
/// packages/opencode/src/session/llm/request.ts). Without
/// `x-opencode-session` the request is turned away (400 MissingSessionID —
/// verified against opencode.ai/zen/go, October 2026); OpenCode routes and
/// caches by it, so the id is derived from the conversation's first user
/// message and stays stable across the conversation's turns and processes.
/// The request id names the single turn and is fresh per attempt.
pub(super) fn opencode_headers(seed: &str) -> Vec<(&'static str, String)> {
    vec![
        ("user-agent", format!("opencode/{OPENCODE_VERSION}")),
        ("x-opencode-session", opencode_id("ses", Some(seed))),
        ("x-opencode-request", opencode_id("msg", None)),
        ("x-opencode-client", "cli".to_string()),
        // OpenCode's project outside a git repository.
        ("x-opencode-project", "global".to_string()),
    ]
}

/// An id in OpenCode's shape (`ses_…` / `msg_…`: the prefix, 12 hex digits
/// and 14 base62 ones). With a seed the id is the
/// seed's sha256 (deterministic: one conversation, one session id); without
/// one it is random (each attempt its own request id).
fn opencode_id(prefix: &str, seed: Option<&str>) -> String {
    const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    // 64 hex digits, either hashed or random (uuid is the workspace's random
    // source; two v4s are the 32 bytes a sha256 would give).
    let hex = match seed {
        Some(seed) => crate::db::sha256_hex(seed),
        None => format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        ),
    };
    let mut id = String::with_capacity(prefix.len() + 27);
    id.push_str(prefix);
    id.push('_');
    id.push_str(&hex[..12]);
    // Raw hash bytes map to base62; pairs of the hex encoding are
    // those same bytes.
    for pair in 0..14 {
        let byte = u8::from_str_radix(&hex[12 + pair * 2..14 + pair * 2], 16).unwrap_or(0);
        id.push(BASE62[byte as usize % BASE62.len()] as char);
    }
    id
}

/// A conversation's stable identity, for `x-opencode-session`: the first user
/// message, which every later turn replays (the conversation id's
/// fallback — cardinal's inbound requests carry no agent session header).
/// Chat and Anthropic bodies list `messages`, Responses `input`, Gemini
/// `contents` (an omitted role there means user). A body with no user item
/// seeds on the whole body — still stable for the same request.
pub(super) fn conversation_seed(body: &Value) -> String {
    let non_empty = |key: &str| {
        body.get(key)
            .and_then(Value::as_array)
            .filter(|items| !items.is_empty())
    };
    let messages = non_empty("messages");
    let gemini = messages.is_none() && non_empty("contents").is_some();
    let items = messages
        .or_else(|| non_empty("contents"))
        .or_else(|| non_empty("input"));
    let first_user = items.and_then(|items| {
        items.iter().find(|item| {
            let role = item.get("role").and_then(Value::as_str);
            role == Some("user") || (gemini && role.is_none())
        })
    });
    first_user.unwrap_or(body).to_string()
}

/// Extract and parse ONLY the first `"role": "user"` item from a raw Chat
/// payload's `messages` array, leaving every other message untouched.
pub(super) fn first_user_message_from_raw(raw: &RawChatPayload) -> Option<Value> {
    let messages_raw = raw.get("messages")?;
    let items: Vec<&RawValue> = serde_json::from_str(messages_raw.get()).ok()?;
    for item in items {
        if raw_message_role_is_user(item) {
            return serde_json::from_str::<Value>(item.get()).ok();
        }
    }
    None
}

/// Byte-for-byte equivalent of [`conversation_seed`] for a [`RawChatPayload`]:
/// parses only the first user message when present, falling back to lazy
/// materialization only when `messages` carries no user turn.
pub(super) fn conversation_seed_from_raw(raw: &RawChatPayload) -> String {
    if let Some(first_user) = first_user_message_from_raw(raw) {
        return first_user.to_string();
    }
    match raw.try_body_value() {
        Ok(value) => conversation_seed(value),
        Err(_) => String::from_utf8_lossy(raw.raw_bytes()).into_owned(),
    }
}

fn raw_message_role_is_user(raw: &RawValue) -> bool {
    struct RoleIsUser(bool);

    enum RoleKey {
        Role,
        Other,
    }

    impl<'de> de::Deserialize<'de> for RoleKey {
        fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct KeyVisitor;

            impl de::Visitor<'_> for KeyVisitor {
                type Value = RoleKey;

                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("message field name")
                }

                fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                    Ok(if value == "role" {
                        RoleKey::Role
                    } else {
                        RoleKey::Other
                    })
                }
            }

            deserializer.deserialize_identifier(KeyVisitor)
        }
    }

    struct IsUserStr(bool);

    impl<'de> de::Deserialize<'de> for IsUserStr {
        fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct StrVisitor;

            impl<'de> de::Visitor<'de> for StrVisitor {
                type Value = IsUserStr;

                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("any JSON value")
                }

                fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                    Ok(IsUserStr(value == "user"))
                }

                fn visit_bool<E: de::Error>(self, _value: bool) -> Result<Self::Value, E> {
                    Ok(IsUserStr(false))
                }

                fn visit_i64<E: de::Error>(self, _value: i64) -> Result<Self::Value, E> {
                    Ok(IsUserStr(false))
                }

                fn visit_u64<E: de::Error>(self, _value: u64) -> Result<Self::Value, E> {
                    Ok(IsUserStr(false))
                }

                fn visit_f64<E: de::Error>(self, _value: f64) -> Result<Self::Value, E> {
                    Ok(IsUserStr(false))
                }

                fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                    Ok(IsUserStr(false))
                }

                fn visit_seq<A: de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Self::Value, A::Error> {
                    while seq.next_element::<de::IgnoredAny>()?.is_some() {}
                    Ok(IsUserStr(false))
                }

                fn visit_map<A: de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Self::Value, A::Error> {
                    while map
                        .next_entry::<de::IgnoredAny, de::IgnoredAny>()?
                        .is_some()
                    {}
                    Ok(IsUserStr(false))
                }
            }

            deserializer.deserialize_any(StrVisitor)
        }
    }

    impl<'de> de::Deserialize<'de> for RoleIsUser {
        fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct MsgVisitor;

            impl<'de> de::Visitor<'de> for MsgVisitor {
                type Value = RoleIsUser;

                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("any JSON value")
                }

                fn visit_map<A: de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut is_user = false;
                    while let Some(key) = map.next_key::<RoleKey>()? {
                        match key {
                            RoleKey::Role => {
                                is_user = map.next_value::<IsUserStr>()?.0;
                            }
                            RoleKey::Other => {
                                let _ = map.next_value::<de::IgnoredAny>()?;
                            }
                        }
                    }
                    Ok(RoleIsUser(is_user))
                }

                fn visit_bool<E: de::Error>(self, _value: bool) -> Result<Self::Value, E> {
                    Ok(RoleIsUser(false))
                }

                fn visit_i64<E: de::Error>(self, _value: i64) -> Result<Self::Value, E> {
                    Ok(RoleIsUser(false))
                }

                fn visit_u64<E: de::Error>(self, _value: u64) -> Result<Self::Value, E> {
                    Ok(RoleIsUser(false))
                }

                fn visit_f64<E: de::Error>(self, _value: f64) -> Result<Self::Value, E> {
                    Ok(RoleIsUser(false))
                }

                fn visit_str<E: de::Error>(self, _value: &str) -> Result<Self::Value, E> {
                    Ok(RoleIsUser(false))
                }

                fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                    Ok(RoleIsUser(false))
                }

                fn visit_seq<A: de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Self::Value, A::Error> {
                    while seq.next_element::<de::IgnoredAny>()?.is_some() {}
                    Ok(RoleIsUser(false))
                }
            }

            deserializer.deserialize_any(MsgVisitor)
        }
    }

    serde_json::from_str::<RoleIsUser>(raw.get())
        .map(|parsed| parsed.0)
        .unwrap_or(false)
}

/// Models that think unconditionally: any `thinking` field — including
/// `{"type":"low"}` — is rejected (HTTP 400 code 1210 "该模型始终思考"). The
/// fixup strips the whole field so the model just runs its default always-on
/// behaviour. Matched on the wire `model` string; extend as vendors ship more
/// always-thinking models. Evidence: bigmodel thinking-mode docs ("GLM-5.3
/// 强制思考不能关闭") + live probe (#84/#85: `disabled` and `low` both 400).
fn is_always_thinking_model(target_model: &str) -> bool {
    let lower = target_model.to_ascii_lowercase();
    lower.contains("glm-5.3") || lower.contains("glm5.3")
}

/// Vendor fixups for passthrough bodies, applied per candidate before send.
/// `vendor_thinking_off_fields` covers upstreams that cannot turn thinking
/// off: today only Zhipu GLM; the always-thinking table
/// (`is_always_thinking_model`) is vendor-agnostic so a future provider can
/// join without a new mechanism. Returns the top-level fields prepare must
/// omit for this candidate — the same skip-list mechanism the learned
/// refusals use, so the client's body is never copied — or an empty slice
/// when the request is fine as-is.
///
/// The provider NAME is user-chosen (e.g. "智谱") so it cannot be relied on
/// alone — the wire endpoint is the factual identity: `bigmodel.cn`
/// (open.bigmodel.cn incl. /api/coding/paas) or `z.ai` (Zhipu's international
/// brand, same GLM models and thinking API).
pub(super) fn vendor_thinking_off_fields(
    name: &str,
    base_url: &str,
    target_model: &str,
    client: ProtocolId,
    upstream: ProtocolId,
    has_thinking: bool,
) -> &'static [&'static str] {
    let glm = is_glm_upstream(name, base_url);
    if !glm
        || client != ProtocolId::OpenAiChat
        || upstream != ProtocolId::OpenAiChat
        || !is_always_thinking_model(target_model)
    {
        return &[];
    }
    if has_thinking { &["thinking"] } else { &[] }
}

// GLM's data-URI strip moved to wire-render time: it is a pure string
// rewrite, so the protocol kernels apply it while serializing (see
// `StripDataUris` in `crate::protocol`) and no tree copy ever exists. The
// reference stays: GLM's chat endpoints reject inline images as data URIs
// (`400 图片输入/格式解析错误`) while bare base64 and remote `https://` URLs
// both work — verified live by CodexPlusPlus #2031 (fixed upstream, v1.6.0)
// and mirrored by the official zai-sdk's `drop_prefix_image_data`.

/// DeepSeek's Chat dialect belongs to the MODEL, not the row that serves it: the
/// official API, OpenCode Go/Zen and Command Code all carry the same DeepSeek
/// models, and a later provider reselling one joins the same rule. So the switch
/// is the upstream model's name — never the provider — and every real row's model
/// carries it (`deepseek-v4.1-flash`, `deepseek/deepseek-v4.1-flash`,
/// `deepseek-v4-pro`). The reasoning-replay rule likewise matches the model
/// (and the host for a renamed one); the model is the half that survives a
/// reseller's own naming.
pub(super) fn is_deepseek_model(model: &str) -> bool {
    model.to_ascii_lowercase().contains("deepseek")
}

/// Concatenate a follower assistant message's `content` onto the call-bearing
/// message it is being joined into. A string joins a string, a null contributes
/// nothing, and an array of parts (an image-carrying turn, vanishingly rare on an
/// assistant message) flattens a string neighbour into a text part — the result
/// stays a plain string whenever both sides are, so the common body keeps its
/// exact shape.
fn concat_content(into: Value, from: Value) -> Value {
    let parts = |value| match value {
        Value::String(text) if !text.is_empty() => vec![Value::String(text)],
        Value::Array(items) => items,
        _ => Vec::new(),
    };
    let mut merged = parts(into);
    merged.extend(parts(from));
    if merged.is_empty() {
        return Value::Null;
    }
    if merged.iter().all(Value::is_string) {
        let text: String = merged
            .into_iter()
            .filter_map(|item| match item {
                Value::String(text) => Some(text),
                _ => None,
            })
            .collect();
        return Value::String(text);
    }
    // Mixed shapes: wrap strings as text parts in their original positions.
    for item in &mut merged {
        if item.is_string() {
            *item = Value::Object(
                [
                    ("type".into(), Value::from("text")),
                    ("text".into(), item.take()),
                ]
                .into_iter()
                .collect(),
            );
        }
    }
    Value::Array(merged)
}

fn follows_tool_call(previous: &Value, current: &Value) -> bool {
    current.get("role").and_then(Value::as_str) == Some("assistant")
        && previous.get("role").and_then(Value::as_str) == Some("assistant")
        && previous
            .get("tool_calls")
            .and_then(Value::as_array)
            .is_some_and(|calls| !calls.is_empty())
}

/// Read-only dry run for [`join_split_tool_call_turns`]: a join is pending
/// exactly when some assistant turn immediately follows a call-bearing
/// assistant turn. The join swallows the follower into the message before it,
/// so the last-joined entry stays the call-bearing one and every later run of
/// consecutive assistants follows a call too — one adjacent pair is therefore
/// enough to prove work exists. Scanning for that pair first lets the
/// passthrough chain skip its single owned copy entirely when no join is
/// pending.
pub(super) fn join_split_tool_call_turns_pending(body: &Value) -> bool {
    let Some(messages) = body.get("messages").and_then(Value::as_array) else {
        return false;
    };
    messages
        .windows(2)
        .any(|pair| follows_tool_call(&pair[0], &pair[1]))
}

/// Join every assistant message that follows a call-bearing assistant message
/// into it, so the calls and the tool messages answering them stay adjacent.
///
/// The Chat wire — DeepSeek's own words for it: "An assistant message with
/// 'tool_calls' must be followed by tool messages responding to each
/// 'tool_call_id' (insufficient tool messages following tool_calls message)" —
/// requires each calling turn's results to come straight after it. A client that
/// splits one turn's parallel calls over two assistant messages, or slips a
/// text-only assistant message between a call and its result, breaks that pairing
/// and loses the whole request: DeepSeek answers 400, and OpenCode Go's backend
/// answers 400 too, there under the thoroughly misleading "The `reasoning_content`
/// in the thinking mode must be passed back to the API" — which names no cause,
/// because the cause is the pairing, not the field (proven live against both
/// 2026-10-15). Joining the follower into the message it follows restores the
/// pairing without reordering or dropping a byte of the turn.
///
/// Only a follower of a CALL-BEARING assistant message is joined, so two plain
/// assistant messages are left as they are. The edit lands in place on the
/// `messages` array — nothing is rebuilt and no whole-body copy is made; the
/// caller either checked [`join_split_tool_call_turns_pending`] (the passthrough
/// chain pays its one owned copy only when work exists) or owns the tree
/// outright (the translation path).
pub(super) fn join_split_tool_call_turns(body: &mut Value) {
    let Some(messages) = body.get_mut("messages").and_then(Value::as_array_mut) else {
        return;
    };
    // dedup_by passes the follower first and keeps the merged previous turn
    // for comparison with the next message in the run.
    messages.dedup_by(|follower, previous| {
        if !follows_tool_call(previous, follower) {
            return false;
        }
        let (Value::Object(previous), Value::Object(follower)) = (previous, follower) else {
            return false;
        };
        let mut follower = std::mem::take(follower);
        let content = previous.entry("content").or_insert(Value::Null);
        *content = concat_content(
            content.take(),
            follower.remove("content").unwrap_or_default(),
        );
        if let Some(Value::Array(calls)) = follower.remove("tool_calls")
            && let Some(Value::Array(merged)) = previous.get_mut("tool_calls")
        {
            merged.extend(calls);
        }
        // Keep the first non-empty reasoning and any fields unique to the follower.
        let keeps_reasoning = previous
            .get("reasoning_content")
            .and_then(Value::as_str)
            .is_some_and(|text| !text.is_empty());
        if !keeps_reasoning && let Some(reasoning) = follower.remove("reasoning_content") {
            previous.insert("reasoning_content".to_owned(), reasoning);
        }
        for (key, value) in follower {
            previous.entry(key).or_insert(value);
        }
        true
    });
}

/// Whether any assistant turn carries non-empty `reasoning_content` —
/// DeepSeek thinking-mode's engagement signal (a present-but-empty field is a
/// placeholder, not engaged thinking). Shared by the fill dry run and the
/// in-place backfill.
fn reasoning_engaged(messages: &[Value]) -> bool {
    messages.iter().any(|m: &Value| {
        m.get("role").and_then(Value::as_str) == Some("assistant")
            && m.get("reasoning_content")
                .and_then(Value::as_str)
                .is_some_and(|text| !text.is_empty())
    })
}

/// Read-only dry run for [`fill_missing_reasoning`]: the backfill only has
/// work when thinking has actually appeared AND at least one assistant turn
/// lacks the field. A fully populated replay needs no edit, and a history
/// with no reasoning at all is already consistent for DeepSeek's
/// all-or-nothing check — both skip the passthrough chain's owned copy.
pub(super) fn fill_missing_reasoning_pending(body: &Value) -> bool {
    let Some(messages) = body.get("messages").and_then(Value::as_array) else {
        return false;
    };
    let any_gap = messages.iter().any(|m: &Value| {
        m.get("role").and_then(Value::as_str) == Some("assistant")
            && m.get("reasoning_content").is_none()
    });
    reasoning_engaged(messages) && any_gap
}

/// DeepSeek thinking mode is all-or-nothing: once ANY assistant turn in the
/// history carries `reasoning_content`, EVERY assistant turn must carry it, and
/// a single gap fails the whole request with
/// `The reasoning_content in the thinking mode must be passed back to the API.`
/// (DeepSeek's own rule, not a gateway invention — see opencode issue #25000.)
///
/// A client that does not know the upstream is a DeepSeek thinking model (an
/// alias like `k4-1m` hides it) only replays reasoning when it feels like it,
/// producing exactly that mixed history. This levels the field: every
/// assistant turn that lacks the field gets an empty one, so the wire is
/// uniformly populated. A turn that already has the field — empty or not — is
/// left untouched, so no real reasoning text is ever overwritten; only the
/// missing structure is backfilled.
///
/// The edit lands in place on the `messages` array — nothing is rebuilt and
/// no whole-body copy is made. The engagement gate lives here too, not only
/// in [`fill_missing_reasoning_pending`], so the translation path can call
/// this directly on its owned tree: without it, a consistently reasoning-free
/// history would come out wearing empty placeholders — a wire DeepSeek would
/// have accepted bare.
pub(super) fn fill_missing_reasoning(body: &mut Value) {
    let Some(messages) = body.get_mut("messages").and_then(Value::as_array_mut) else {
        return;
    };
    if !reasoning_engaged(messages) {
        return;
    }
    for message in messages.iter_mut() {
        if message.get("role").and_then(Value::as_str) != Some("assistant") {
            continue;
        }
        // Backfill only a turn with no `reasoning_content` key at all; an
        // existing key — even an empty string — is the client's own statement
        // and is preserved verbatim.
        if message.get("reasoning_content").is_none()
            && let Some(object) = message.as_object_mut()
        {
            object.insert("reasoning_content".to_owned(), Value::String(String::new()));
        }
    }
}

/// The Chat-body adaptations one candidate's request needs, decided once in the
/// candidate loop and honored by both prepare paths (same-protocol passthrough
/// and cross-protocol translation). Both are vendor dialects of the outgoing
/// Chat wire, and both default off — the common request borrows the client's own
/// tree and copies nothing.
#[derive(Clone, Copy, Default)]
pub(super) struct ChatFixups {
    /// GLM chat upstream: inline images must go out as bare base64, never data
    /// URIs — applied by the protocol kernels at wire-render time (see
    /// `StripDataUris` in `crate::protocol`), never by rewriting the tree.
    pub(super) strip_glm_images: bool,
    /// DeepSeek Chat dialect (see [`is_deepseek_model`]): a calling assistant
    /// turn must be followed straight away by its tool results (see
    /// [`join_split_tool_call_turns`]).
    pub(super) deepseek_dialect: bool,
}
