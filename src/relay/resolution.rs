//! Model-string resolution into the candidate set (direct provider or route alias).

use std::sync::Arc;

use super::{candidates, route_cache, trace, weighted};
use crate::store;
use crate::translation::ir::Effort;

/// Model resolution: the client-supplied model string picks the candidate set.
///
/// Two ways to call:
/// - `"<provider_name>/<upstream_model>"` whose prefix names an ENABLED provider → that provider's
///   enabled keys in global (position, id) order, all serving the suffix model (direct path);
/// - otherwise the string is looked up as a route alias → one candidate per
///   entry in the route's STORED order (the user-arranged GUI order), each
///   entry carrying its own account and upstream model (route path).
pub(super) enum Resolution {
    /// alias = Some(route) on the route path, None on the direct path.
    /// `window_skipped` counts route entries filtered out by their active
    /// window — it shapes the error when nothing at all is triable.
    /// `secret_skipped` counts keys dropped from candidacy because their secret
    /// could not be read (logged per key; it never shapes a new status code —
    /// an emptied candidate set still takes the existing 404/503 paths).
    /// `excluded` carries candidates filtered during expansion (disabled keys,
    /// window-denied entries, model-not-allowed) with their skip reasons.
    Candidates {
        alias: Option<String>,
        /// The route's strategy on the route path: it orders the candidate list
        /// (one candidate per entry). Direct `provider/model` resolution is
        /// always Smart, a deliberate exception (plan D5): its keys are
        /// interchangeable routes to one model, so ranking them by quota beats
        /// always taking the first account by position.
        strategy: store::RouteStrategy,
        weighted: Option<weighted::Snapshot>,
        candidates: Vec<candidates::Candidate>,
        /// Trace summaries only: excluded entries never retain key rows.
        excluded: Vec<trace::CandidateTrace>,
        window_skipped: usize,
        secret_skipped: usize,
        /// 路由层固定 effort 档位(升序,解析自 `RouteRow.efforts`):
        /// `Some` = 路由已配置(含显式空表 = 不 clamp),`None` = 直连路径
        /// 或 legacy 路由(快照 clamp)。每次请求解析一次,各 attempt 共享引用。
        efforts: Option<Box<[Effort]>>,
        /// Session affinity switch (`RouteRow.sticky`). A route can turn it
        /// off; the direct `provider/model` path has no route to configure and
        /// stays sticky. Off means dispatch derives no pin key and neither
        /// reads, promotes, records nor clears a pin.
        sticky: bool,
    },
    /// `"provider/"` — the direct path with an empty upstream model.
    EmptySuffix,
    /// Neither an enabled-provider prefix nor a route alias.
    NoRoute,
}

/// Check the required credential once per shared row. Static keys are borrowed
/// at injection; OAuth tokens are resolved per attempt. Keep inactive rows so
/// expansion can report them as disabled rather than dangling.
fn filter_credentials(
    mut keys: Vec<Arc<store::ProviderKeyRow>>,
) -> (Vec<Arc<store::ProviderKeyRow>>, usize) {
    let total = keys.len();
    keys.retain(|key| {
        let (valid, warning) = match key.auth_kind.as_str() {
            "kiro_oidc" => (
                key.kiro_oauth().is_some(),
                "Kiro provider key has no OAuth bundle; skipped",
            ),
            "opencode_oauth" => (
                key.opencode_oauth().is_some(),
                "OpenCode provider key has no OAuth bundle; skipped",
            ),
            "openai_oauth" => (
                key.openai_oauth().is_some(),
                "OpenAI provider key has no OAuth bundle; skipped",
            ),
            "cursor_oauth" => (
                key.cursor_oauth().is_some(),
                "Cursor provider key has no OAuth bundle; skipped",
            ),
            "workbuddy_oauth" => (
                key.workbuddy_oauth().is_some(),
                "WorkBuddy provider key has no OAuth bundle; skipped",
            ),
            "zcode_oauth" => (
                key.zcode_oauth().is_some(),
                "ZCode provider key has no OAuth bundle; skipped",
            ),
            _ => (
                key.api_key.is_some(),
                "provider key has no api_key; skipped",
            ),
        };
        if !valid {
            tracing::warn!(key_id = key.id, "{warning}");
        }
        valid
    });
    let skipped = total - keys.len();
    (keys, skipped)
}

pub(super) fn resolve(
    route_cache: &route_cache::RouteCache,
    model: &str,
    now: jiff::ZonedDateTime,
) -> anyhow::Result<Resolution> {
    if let Some((prefix, upstream_model)) = model.split_once('/') {
        if upstream_model.is_empty() {
            return Ok(Resolution::EmptySuffix);
        }
        if let Some(provider) = route_cache.provider_by_name(prefix)
            && provider.enabled
        {
            let keys = route_cache.keys_for_provider(provider.id);
            let (keys, secret_skipped) = filter_credentials(keys);
            let (candidates, excluded) = candidates::expand_direct(provider, keys, upstream_model);
            return Ok(Resolution::Candidates {
                alias: None,
                // Deliberate (plan D5): direct `provider/model` stays
                // quota-ranked even though route entries are per account
                // again. These keys are interchangeable routes to ONE model,
                // so stored position ordering would pin a multi-account
                // provider to its first account forever; position only breaks
                // quota ties inside `smart::order`.
                strategy: store::RouteStrategy::Smart,
                weighted: None,
                candidates,
                excluded,
                window_skipped: 0,
                secret_skipped,
                efforts: None,
                sticky: true,
            });
        }
        // No enabled provider with this name: fall through to the route lookup
        // (a route alias may itself contain `/`).
    }
    match route_cache.route_with_weighted_state(model) {
        Some((route, weighted)) => {
            // One candidate per entry: each entry names its own account, so
            // the key set is just the entries' key ids (dangling ids drop out).
            // Deduplicate so one account serving multiple models has its
            // credential checked (and any missing credential counted) once.
            let mut key_ids: Vec<i64> = route.entries.iter().map(|entry| entry.key_id).collect();
            key_ids.sort_unstable();
            key_ids.dedup();
            let keys = route_cache.keys_by_ids(&key_ids);
            let (keys, secret_skipped) = filter_credentials(keys);
            let mut provider_ids: Vec<i64> = keys.iter().map(|key| key.provider_id).collect();
            provider_ids.sort_unstable();
            provider_ids.dedup();
            let providers = route_cache
                .providers_by_ids(&provider_ids)
                .into_iter()
                .map(|provider| (provider.id, provider))
                .collect();
            // The active window is judged against `now` (the request's local-time
            // read), not a fresh clock read inside expansion.
            let expansion = candidates::expand_route(&route.entries, keys, &providers, now);
            let mut candidates = expansion.candidates;
            let excluded = expansion.excluded;
            for candidate in &mut candidates {
                candidate.route_alias = Some(route.alias.clone());
            }
            // 读路径宽容:store 写时已归一化;这里防御性解析,坏名跳过。
            let efforts = route.efforts.as_deref().map(|names| {
                names
                    .iter()
                    .filter_map(|name| Effort::parse_name(name))
                    .filter(|level| !matches!(level, Effort::None))
                    .collect::<Vec<_>>()
                    .into_boxed_slice()
            });
            Ok(Resolution::Candidates {
                alias: Some(route.alias),
                strategy: route.strategy,
                weighted,
                candidates,
                excluded,
                window_skipped: expansion.window_skipped,
                secret_skipped,
                efforts,
                sticky: route.sticky,
            })
        }
        None => Ok(Resolution::NoRoute),
    }
}
