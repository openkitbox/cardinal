//! `/v1/models` model objects: each route is exposed as a full standard model
//! object, enriched with the model attributes derivable from the member keys'
//! model-list snapshots (see [`crate::probe`]).
//!
//! Derivation is pure and total: a route whose entries cannot ALL be resolved
//! against the snapshots (snapshot missing, model absent from it) still lists —
//! it just carries no derived attributes. An entry whose account is gone (key
//! deleted, disabled or archived) contributes nothing instead of voiding the
//! route, exactly as dispatch skips it. A declared context window on the route
//! always wins over derivation. So does a declared efforts list, `Some([])`
//! being an explicit "no variants" that suppresses derivation altogether.
//!
//! When the route declares no levels, a member model with no levels of its own
//! may borrow the levels declared under the ROUTE ALIAS in other servable key
//! snapshots: member ids are upstream names, the alias is the advertised id.
//! Several alias snapshots intersect before lending anything; a member that
//! declares its own levels keeps them. Order always follows the first
//! contributing list. Paused entries contribute neither as members nor as
//! borrow sources.

use std::borrow::Cow;
use std::collections::HashSet;

use serde_json::{Value, json};

use crate::probe::ProbeModel;
use crate::store::{KeyModels, RouteRow};

/// The standard /v1/models object for one route:
/// - always: `id` (the route alias), `object: "model"`, `created: 0`,
///   `owned_by: "cardinal"`;
/// - `context_window` / `context_length` / `max_input_tokens` (the names
///   different clients read the window by):
///   the route's DECLARED window when set, else the minimum over the member
///   models' snapshots (only when every resolving entry yields a model AND
///   every resolved model carries a context value);
/// - `max_output_tokens`: the minimum over members (same all-members rule);
/// - `modalities.input`: `["text", …]` — the intersection of all members'
///   extra input modalities (a modality is advertised only when every member
///   lists it);
/// - `reasoning: true` + `supported_reasoning_levels`: the route's DECLARED
///   efforts list when set (`Some([])` suppresses the block entirely — no
///   reasoning variants, in fixed order otherwise), else the intersection of
///   the members that DECLARE effort levels (a member whose list is silent is
///   treated as unconstrained, not as a veto), in the first declaring member's
///   order, only when non-empty. A silent member can borrow levels declared
///   under the route alias by other key snapshots; see [`route_efforts`].
///
/// A resolving entry contributes the model its own account serves. An entry
/// whose account is not in `keys` (deleted, disabled, archived) contributes
/// nothing (dispatch skips it too). An entry whose account IS present but whose
/// snapshot cannot resolve the model (no snapshot, model absent from it) voids
/// ALL derived fields; a declared context window and a declared efforts list
/// are still emitted.
///
/// `chat_capable` = the route serves a chat protocol. A retrieval route
/// (`openai_embeddings`) is listed — OpenAI's own catalog lists embedding
/// models — but bare: it gets no context window, no modalities and no
/// reasoning, because none of those describe an embeddings id and a picker
/// would trust them. Its derived attributes are suppressed wholesale rather
/// than individually, so the enrichment block stays one decision.
pub fn route_model_object(route: &RouteRow, keys: &[KeyModels], chat_capable: bool) -> Value {
    let mut object = json!({
        "id": route.alias,
        "object": "model",
        "created": 0,
        "owned_by": "cardinal",
    });
    // A retrieval route is listed bare (see the doc comment): nothing below
    // describes an embeddings id, a declared context window included.
    if !chat_capable {
        return object;
    }
    if let Some(window) = route.context_window {
        object["context_window"] = window.into();
        object["context_length"] = window.into();
        object["max_input_tokens"] = window.into();
    }
    let members = resolve_members(route, keys);
    if let Some(members) = &members {
        if route.context_window.is_none()
            && let Some(context) = members.iter().map(|model| model.context).min()
            && let Some(context) = context
        {
            object["context_window"] = context.into();
            object["context_length"] = context.into();
            object["max_input_tokens"] = context.into();
        }
        if let Some(Some(max_output)) = members.iter().map(|model| model.max_output).min() {
            object["max_output_tokens"] = max_output.into();
        }
        // Routes are multimodal at the gateway level: every member model in every
        // route accepts image input, so the route advertises it unconditionally
        // regardless of what each provider's /models snapshot reports.
        object["modalities"] = json!({ "input": ["text", "image"] });
    }
    // 声明档位不依赖成员快照可得(空路由/缺快照也能广告);
    // 其余情形的全部规则由 route_efforts 单一所有者决定。
    let efforts = route_efforts(route, keys);
    if !efforts.is_empty() {
        object["reasoning"] = true.into();
        object["supported_reasoning_levels"] = efforts
            .into_iter()
            .map(|effort| json!({ "effort": effort }))
            .collect();
    }
    object
}

/// The levels a route advertises, in display order. Pure: both `/v1/models`
/// and the admin bootstrap derive from the same function.
///
/// `Some(list)` is fixed (including `Some([])` = no variants) and never reads
/// snapshots. Otherwise each member's declared levels are canonicalized, and a
/// member whose snapshot is silent borrows the intersection of levels declared
/// under the route alias by other non-paused keys' snapshots. A silent member
/// with no alias snapshot remains unconstrained rather than vetoing the route.
#[must_use]
pub fn route_efforts(route: &RouteRow, keys: &[KeyModels]) -> Vec<String> {
    if let Some(efforts) = &route.efforts {
        return efforts.clone();
    }
    let Some(members) = resolve_members(route, keys) else {
        return Vec::new();
    };
    let borrowed = borrowed_alias_efforts(route, keys);
    // Snapshots may predate probe-side normalization; canonicalize the levels
    // that actually contribute. Borrowed levels are already canonical, so a
    // silent member reuses that one list without copying it again.
    let declared: Vec<Cow<'_, [String]>> = members
        .iter()
        .map(|model| {
            if model.effort_levels.is_empty() {
                Cow::Borrowed(borrowed.as_slice())
            } else {
                Cow::Owned(crate::translation::ir::Effort::canonical_levels(
                    &model.effort_levels,
                ))
            }
        })
        .filter(|levels| !levels.is_empty())
        .collect();
    intersection(declared.iter().map(Cow::as_ref))
}

/// Levels declared under the route alias by servable keys, intersected in
/// snapshot order. A key known only through paused entries is not a live route
/// candidate, so its snapshot cannot lend levels either.
fn borrowed_alias_efforts(route: &RouteRow, keys: &[KeyModels]) -> Vec<String> {
    let mut paused_only: HashSet<i64> = route
        .entries
        .iter()
        .filter(|entry| entry.paused)
        .map(|entry| entry.key_id)
        .collect();
    for entry in &route.entries {
        if !entry.paused {
            paused_only.remove(&entry.key_id);
        }
    }
    let lists: Vec<Vec<String>> = keys
        .iter()
        .filter(|key| !paused_only.contains(&key.id))
        .filter_map(|key| key.models.as_ref())
        .flatten()
        .filter(|model| model.id == route.alias && !model.effort_levels.is_empty())
        .map(|model| crate::translation::ir::Effort::canonical_levels(&model.effort_levels))
        .filter(|levels| !levels.is_empty())
        .collect();
    intersection(lists.iter().map(Vec::as_slice))
}

/// The Gemini `/v1beta/models` object for one route:
/// `name: models/<alias>`, `displayName: <alias>`, the two generation
/// methods, and the token limits derivable from the same member resolution
/// as [`route_model_object`] — omitted when not derivable.
pub fn gemini_model_object(route: &RouteRow, keys: &[KeyModels]) -> Value {
    let mut object = json!({
        "name": format!("models/{}", route.alias),
        "displayName": route.alias,
        "supportedGenerationMethods": ["generateContent", "streamGenerateContent"],
    });
    let members = resolve_members(route, keys);
    // A declared context window on the route always wins over derivation.
    let context = route
        .context_window
        .and_then(|window| u64::try_from(window).ok())
        .or_else(|| {
            members
                .as_deref()
                .and_then(|members| members.iter().map(|model| model.context).min().flatten())
        });
    if let Some(context) = context {
        object["inputTokenLimit"] = context.into();
    }
    if let Some(max_output) = members
        .as_deref()
        .and_then(|members| members.iter().map(|model| model.max_output).min().flatten())
    {
        object["outputTokenLimit"] = max_output.into();
    }
    object
}

/// Every route entry's member model: the one its own account (key) serves —
/// the key's snapshot must exist and contain the entry's model id. An entry
/// whose account is gone from `keys` is skipped, not fatal: dispatch skips it
/// too, so it must not void the surviving entries' attributes. `None` when an
/// entry with a key fails to resolve, or when no entry contributed a member.
/// Empty routes are a real state (key deletion cascades entries out, the
/// emptied route keeps its alias so it can be re-pointed) and resolve to no
/// attributes. Paused entries are skipped exactly as dispatch skips them, so
/// they cannot lower a derived context window or narrow derived efforts.
fn resolve_members<'a>(route: &RouteRow, keys: &'a [KeyModels]) -> Option<Vec<&'a ProbeModel>> {
    if route.entries.is_empty() {
        return None;
    }
    let mut members: Vec<&'a ProbeModel> = Vec::new();
    for entry in &route.entries {
        if entry.paused {
            // Kept in the route config but never dispatched; it must not
            // contribute derived attributes either.
            continue;
        }
        let Some(key) = keys.iter().find(|key| key.id == entry.key_id) else {
            // Dangling entry, or an account that is disabled/archived: the
            // cache's key-model snapshot (`servable_key_models`) drops it, so it
            // never reaches `keys`.
            // Dispatch skips such an entry, so derivation must skip it too
            // instead of voiding the whole route. The `members.is_empty()`
            // check below covers the case where NO entry contributes.
            continue;
        };
        // The whitelist gates the same way relay dispatch does: a key that does
        // not serve the entry's model is not a member at all — skip it (do not
        // poison the whole route the way an unresolvable key does).
        let whitelisted_away = key.allowed_models.as_ref().is_some_and(|allowed| {
            !allowed.is_empty() && !allowed.iter().any(|model| model == &entry.model)
        });
        if whitelisted_away {
            continue;
        }
        let member = key
            .models
            .as_ref()?
            .iter()
            .find(|model| model.id == entry.model)?;
        members.push(member);
    }
    // Every member whitelisted away: nothing to derive from (the route still
    // exists and is listed, just without derived attributes).
    if members.is_empty() {
        return None;
    }
    Some(members)
}

/// The values present in EVERY list, in the first list's order, deduplicated.
/// `"text"` is never in the extras (the probe already strips it; filtered
/// defensively).
fn intersection<'a>(lists: impl Iterator<Item = &'a [String]>) -> Vec<String> {
    let lists: Vec<&[String]> = lists.collect();
    let Some(first) = lists.first() else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for item in *first {
        if item.as_str() != "text"
            && !out.contains(item)
            && lists[1..].iter().all(|list| list.contains(item))
        {
            out.push(item.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{RouteEntry, RouteStrategy};

    fn model(id: &str, levels: &[&str]) -> ProbeModel {
        ProbeModel {
            id: id.to_owned(),
            rate_multiplier: None,
            context: None,
            max_output: None,
            input_modalities: Vec::new(),
            effort_levels: levels.iter().map(|name| (*name).to_owned()).collect(),
            default_effort: None,
            service_tiers: Vec::new(),
        }
    }

    fn key(id: i64, models: Vec<ProbeModel>) -> KeyModels {
        KeyModels {
            id,
            models: Some(models),
            allowed_models: None,
        }
    }

    fn entry(key_id: i64, model: &str, paused: bool) -> RouteEntry {
        RouteEntry {
            key_id,
            model: model.to_owned(),
            weight: 100,
            label: None,
            max_concurrency: None,
            rules: Vec::new(),
            active_window: None,
            paused,
            service_tier: None,
        }
    }

    fn route(alias: &str, entries: Vec<RouteEntry>, efforts: Option<Vec<String>>) -> RouteRow {
        RouteRow {
            incarnation: 1,
            alias: alias.to_owned(),
            entries,
            context_window: None,
            strategy: RouteStrategy::Ordered,
            note: None,
            efforts,
        }
    }

    fn names(levels: &[&str]) -> Vec<String> {
        levels.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn production_shape_borrows_alias_levels_for_silent_members() {
        let route = route(
            "k3.1-pro",
            (1..=4)
                .map(|id| entry(id, "hy4-flash-free", false))
                .collect(),
            None,
        );
        let keys: Vec<KeyModels> = (1..=4)
            .map(|id| key(id, vec![model("hy4-flash-free", &[])]))
            .chain([key(11, vec![model("k3.1-pro", &["low", "high", "max"])])])
            .collect();

        assert_eq!(route_efforts(&route, &keys), names(&["low", "high", "max"]));
        let object = route_model_object(&route, &keys, true);
        assert_eq!(object["reasoning"], true);
        assert_eq!(
            object["supported_reasoning_levels"],
            serde_json::json!([
                { "effort": "low" },
                { "effort": "high" },
                { "effort": "max" },
            ])
        );
    }

    #[test]
    fn multiple_alias_snapshots_intersect_before_lending() {
        let route = route("k3.1-pro", vec![entry(1, "hy4-flash-free", false)], None);
        let keys = [
            key(1, vec![model("hy4-flash-free", &[])]),
            key(11, vec![model("k3.1-pro", &["low", "high", "max"])]),
            key(12, vec![model("k3.1-pro", &["max", "high"])]),
        ];

        assert_eq!(route_efforts(&route, &keys), names(&["high", "max"]));
    }

    #[test]
    fn member_levels_intersect_with_borrowed_levels() {
        let route = route(
            "k3.1-pro",
            vec![
                entry(1, "hy4-flash-free", false),
                entry(2, "hy4-flash-free", false),
            ],
            None,
        );
        let keys = [
            key(1, vec![model("hy4-flash-free", &["low", "high"])]),
            key(2, vec![model("hy4-flash-free", &[])]),
            key(11, vec![model("k3.1-pro", &["high", "max"])]),
        ];

        assert_eq!(route_efforts(&route, &keys), names(&["high"]));
    }

    #[test]
    fn no_alias_snapshot_leaves_member_levels_unchanged() {
        let route = route("k3.1-pro", vec![entry(1, "hy4-flash-free", false)], None);
        let keys = [
            key(1, vec![model("hy4-flash-free", &["low", "high"])]),
            key(11, vec![model("other-model", &["max"])]),
        ];

        assert_eq!(route_efforts(&route, &keys), names(&["low", "high"]));
    }

    #[test]
    fn declared_empty_levels_suppress_borrowing() {
        let route = route(
            "k3.1-pro",
            vec![entry(1, "hy4-flash-free", false)],
            Some(Vec::new()),
        );
        let keys = [
            key(1, vec![model("hy4-flash-free", &[])]),
            key(11, vec![model("k3.1-pro", &["low", "high", "max"])]),
        ];

        assert!(route_efforts(&route, &keys).is_empty());
        let object = route_model_object(&route, &keys, true);
        assert!(object.get("reasoning").is_none());
        assert!(object.get("supported_reasoning_levels").is_none());
    }

    #[test]
    fn declared_route_levels_win_over_snapshots() {
        let route = route(
            "k3.1-pro",
            vec![entry(1, "hy4-flash-free", false)],
            Some(names(&["max", "low"])),
        );
        let keys = [
            key(1, vec![model("hy4-flash-free", &["high"])]),
            key(11, vec![model("k3.1-pro", &["low"])]),
        ];

        assert_eq!(route_efforts(&route, &keys), names(&["max", "low"]));
    }

    #[test]
    fn paused_entries_are_neither_members_nor_borrow_sources() {
        let route = route(
            "k3.1-pro",
            vec![
                entry(1, "hy4-flash-free", false),
                entry(2, "k3.1-pro", true),
            ],
            None,
        );
        let keys = [
            key(1, vec![model("hy4-flash-free", &[])]),
            key(2, vec![model("k3.1-pro", &["low"])]),
            key(11, vec![model("k3.1-pro", &["low", "high", "max"])]),
        ];

        assert_eq!(route_efforts(&route, &keys), names(&["low", "high", "max"]));
    }

    #[test]
    fn paused_only_borrow_source_cannot_lend() {
        let route = route(
            "k3.1-pro",
            vec![
                entry(1, "hy4-flash-free", false),
                entry(2, "k3.1-pro", true),
            ],
            None,
        );
        let keys = [
            key(1, vec![model("hy4-flash-free", &[])]),
            key(2, vec![model("k3.1-pro", &["low", "high", "max"])]),
        ];

        assert!(route_efforts(&route, &keys).is_empty());
    }
}
