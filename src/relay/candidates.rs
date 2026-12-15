//! Candidate expansion: a candidate is ONE ROUTE ENTRY — one account (key row)
//! plus its provider and the single upstream model it serves. Failure cooldown
//! policy lives in `failover`.
//!
//! Ordering contracts:
//! - the direct path (`provider/model`) expands to the provider's active keys
//!   in their single global (position, id) order — the store's ORDER BY
//!   contract — all serving the same model. That is the EXPANSION order only:
//!   `ordering::order_ready` ranks it by quota, because direct resolution is
//!   deliberately Smart (see [`expand_direct`]);
//! - a route expands to one candidate per entry, in the entries' STORED order
//!   (the order the user arranged in the GUI); `ordering::order_ready` then
//!   splits fallback entries from primaries, applies the route's strategy to
//!   the primaries only (Ordered keeps them, Rotate moves the cursor over them,
//!   Smart ranks them by quota, Weighted scores them), and appends the
//!   fallbacks in stored order;
//! - a failure cools at its own granularity (whole key, or one (key, model)
//!   pair for an unserved model — see `failover`); the dispatcher skips a
//!   resting or quota-blocked account at assignment time and waits for its
//!   expiry, so such a candidate is never sent, and only tries fallbacks once
//!   no primary can serve.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

use jiff::ZonedDateTime;
use secrecy::SecretString;

use super::trace::SkipReason;
use crate::openai_tier::OpenAiServiceTier;
use crate::store::{ProviderKeyRow, ProviderRow, RouteEntry};
use crate::translation::ir::Effort;
use crate::upstream::ProxySpec;

/// One triable candidate: the route entry's account (key row), the provider it
/// belongs to, and the upstream model to request.
#[derive(Clone, Debug)]
pub struct Candidate {
    /// Shared with the route cache: every candidate of one account points at
    /// the same row, never a copy of it.
    pub key: Arc<ProviderKeyRow>,
    /// The key's secret, resolved from the secret store in one batch at resolve
    /// time (SecretString: zeroize-on-drop, redacted Debug — never log it).
    pub secret: SecretString,
    pub provider: ProviderRow,
    pub upstream_model: String,
    /// Route alias this candidate came from (None on the direct path).
    pub route_alias: Option<String>,
    /// Per-item concurrency cap of the route entry (None = only the key-level
    /// cap applies).
    pub entry_cap: Option<i32>,
    pub weight: u16,
    /// Effort levels the candidate's snapshot says its upstream model accepts,
    /// canonical and ascending. `None` = unconstrained (no snapshot, model
    /// absent from it, or nothing listed).
    pub supported_efforts: Option<Box<[Effort]>>,
    /// The vendor-declared default level for this model, canonical; `None`
    /// when the snapshot does not name one.
    pub default_effort: Option<Effort>,
    /// The context window the vendor advertises for THIS candidate's upstream
    /// model, from the key's cached model-list snapshot (`ProbeModel::context`,
    /// i.e. the model's input window). `None` when the snapshot has no such
    /// entry, which the Kiro decoder reads as "no input estimate" — never zero.
    pub context_window: Option<u64>,
    /// OpenAI speed tier configured on this route entry. Direct candidates and
    /// entries without a tier stay on Standard.
    pub service_tier: OpenAiServiceTier,
    /// Fallback route entry: dispatched only after every non-fallback
    /// candidate is unavailable; never ranked, weighted, or rotated with the
    /// primary pool. Direct candidates are always primary.
    pub fallback: bool,
}

impl Candidate {
    /// Price key for this candidate: only a non-standard tier gets a variant
    /// suffix. Admission and the attempt price with the same key, so a billed
    /// caller can never fall back to the base price.
    #[must_use]
    pub fn price_model(&self) -> Cow<'_, str> {
        super::policy::service_tier_price_key(self.service_tier, &self.upstream_model)
    }

    /// Whether this candidate's model snapshot advertises its tier. The public
    /// API does not advertise tiers, so Fast is universally available there;
    /// Ultrafast still needs its whitelist or an advertised tier.
    #[must_use]
    pub fn service_tier_supported(&self, public_api: bool) -> bool {
        if self.service_tier == OpenAiServiceTier::Standard {
            return true;
        }
        if public_api && self.service_tier == OpenAiServiceTier::Fast {
            // Fast is universally available on the public API: no snapshot
            // lookup or synthetic advertised-tier allocation is needed.
            return true;
        }
        // A snapshot alias resolves to its canonical model id; the whitelist
        // and the advertised tiers are keyed by that id, not by the alias.
        let entry = snapshot_entry(&self.key, &self.upstream_model);
        let model_id = entry.map_or(self.upstream_model.as_str(), |entry| entry.id.as_str());
        let advertised = entry.map_or(&[][..], |entry| entry.service_tiers.as_slice());
        self.service_tier.supports(model_id, advertised)
    }

    /// The key half of the candidate's (key, model) rest identity — a
    /// model-scoped rest only defers entries serving that model.
    pub fn rest_key(&self) -> i64 {
        self.key.id
    }

    /// Credential injection material (expose only at the injection point).
    pub fn credential(&self) -> &SecretString {
        &self.secret
    }

    /// The account's egress proxy, parsed once at the resolve boundary from the
    /// route-cache row (never re-read from the database, never cloned per
    /// token/chunk). `None` degrades to the direct transport path.
    pub fn proxy(&self) -> Option<ProxySpec> {
        ProxySpec::from_stored(self.key.proxy_url.as_deref(), self.key.id)
    }
}

/// The key's model whitelist: None or an empty list = unrestricted; a
/// non-empty list must contain `upstream_model` (exact string match, no
/// globbing) for the key to be a candidate for it.
fn serves_model(key: &ProviderKeyRow, upstream_model: &str) -> bool {
    key.allowed_models.as_ref().is_none_or(|allowed| {
        allowed.is_empty() || allowed.iter().any(|model| model == upstream_model)
    })
}

/// A snapshot entry is selected by its exact configured id first. An alias, a
/// provider prefix, or a thinking suffix falls back to the canonical id only
/// for a recognized GPT variant (the same mapping the KAS body uses); any other
/// writing stays without metadata, so derived accounting fails closed.
fn snapshot_entry<'a>(
    key: &'a ProviderKeyRow,
    model: &str,
) -> Option<&'a crate::probe::ProbeModel> {
    let models = key.models.as_ref()?;
    if let Some(entry) = models.iter().find(|entry| entry.id == model) {
        return Some(entry);
    }
    let lower = model.trim().to_ascii_lowercase();
    if !lower.contains("gpt") {
        return None;
    }
    let canonical = crate::kiro::gpt_model(&lower)?;
    models
        .iter()
        .find(|entry| entry.id.eq_ignore_ascii_case(canonical))
}

/// The candidate model's effort dial from the key's cached model-list
/// snapshot: canonical levels (ascending) plus the vendor-declared default.
/// A missing snapshot/model or an empty level list yields `(None, default)`,
/// meaning dispatch does not clamp (the default may still repair unknown
/// names).
fn effort_support(key: &ProviderKeyRow, model: &str) -> (Option<Box<[Effort]>>, Option<Effort>) {
    let Some(entry) = snapshot_entry(key, model) else {
        return (None, None);
    };
    let mut levels: Vec<Effort> = entry
        .effort_levels
        .iter()
        .filter_map(|name| Effort::parse_name(name))
        .filter(|level| !matches!(level, Effort::None))
        .collect();
    levels.sort_by_key(|level| level.rank().unwrap_or(u8::MAX));
    levels.dedup();
    let default = entry
        .default_effort
        .as_deref()
        .and_then(Effort::parse_name)
        .filter(|level| !matches!(level, Effort::None));
    if levels.is_empty() {
        return (None, default);
    }
    (Some(levels.into_boxed_slice()), default)
}

/// The candidate model's declared context window from the key's cached
/// model-list snapshot. A missing snapshot or entry yields `None`.
fn model_context(key: &ProviderKeyRow, model: &str) -> Option<u64> {
    snapshot_entry(key, model).and_then(|entry| entry.context)
}

/// Direct path ("<provider>/<model>"): the provider's active keys — which must arrive in global
/// (position, id) order (the store's ORDER BY contract), each paired with its resolved secret —
/// all serving the same upstream model. This is the expansion order; quota ranking happens in
/// `ordering::order_ready`.
///
/// Direct resolution is deliberately `RouteStrategy::Smart` even though entries are per account
/// again: these keys are interchangeable routes to ONE model, so ranking them by quota surplus is
/// what keeps a multi-account provider from always using the first account. Their stored
/// (position, id) order only breaks quota ties. Returns the candidates plus the excluded ones
/// with their reasons.
pub fn expand_direct(
    provider: ProviderRow,
    keys: Vec<(Arc<ProviderKeyRow>, SecretString)>,
    upstream_model: &str,
) -> (Vec<Candidate>, Vec<(Candidate, SkipReason)>) {
    let mut candidates = Vec::with_capacity(keys.len());
    let mut excluded = Vec::new();
    for (key, secret) in keys {
        // `fetch_key_secrets` hands inactive rows through on purpose, so a
        // disabled or archived account is excluded here with a reason instead
        // of silently disappearing from the provider's key list.
        let skip = if !key.active() {
            Some(SkipReason::Disabled)
        } else if !serves_model(&key, upstream_model) {
            Some(SkipReason::ModelNotAllowed)
        } else {
            None
        };
        let (supported, default) = effort_support(&key, upstream_model);
        let context_window = model_context(&key, upstream_model);
        let candidate = Candidate {
            provider: provider.clone(),
            key,
            secret,
            upstream_model: upstream_model.to_owned(),
            route_alias: None,
            entry_cap: None,
            weight: 1,
            supported_efforts: supported,
            default_effort: default,
            context_window,
            service_tier: OpenAiServiceTier::Standard,
            fallback: false,
        };
        match skip {
            Some(reason) => excluded.push((candidate, reason)),
            None => candidates.push(candidate),
        }
    }
    (candidates, excluded)
}

/// Route expansion result: the candidates plus how many entries were skipped
/// purely because their availability rules deny the dispatch time (so an
/// empty result can tell "no route" apart from "nothing active right now").
pub struct Expansion {
    pub candidates: Vec<Candidate>,
    pub window_skipped: usize,
    /// Candidates excluded during expansion, with the reason.
    pub excluded: Vec<(Candidate, SkipReason)>,
}

/// Route path: ONE CANDIDATE PER ENTRY — the same account may appear several
/// times with different models, and one entry never expands to another
/// account. Candidates keep the entries' STORED order (the order the user
/// arranged in the GUI); key position never reorders a route. A dangling entry
/// (its account is gone from `keys`) is skipped silently. A paused entry is
/// excluded as `Paused` without counting as a window skip. An inactive account
/// or a disabled provider excludes the entry as `Disabled`, a whitelist that
/// lacks the entry's model as `ModelNotAllowed`, and an entry whose
/// availability rules deny `now` as `WindowSkipped`.
pub fn expand_route(
    entries: &[RouteEntry],
    keys: Vec<(Arc<ProviderKeyRow>, SecretString)>,
    providers: &HashMap<i64, ProviderRow>,
    now: ZonedDateTime,
) -> Expansion {
    let keys_by_id: HashMap<i64, (Arc<ProviderKeyRow>, SecretString)> = keys
        .into_iter()
        .map(|(key, secret)| (key.id, (key, secret)))
        .collect();
    let mut window_skipped = 0;
    let mut candidates = Vec::with_capacity(entries.len());
    let mut excluded = Vec::new();
    for entry in entries {
        let Some((key, secret)) = keys_by_id.get(&entry.key_id) else {
            continue; // dangling entry: its account is gone
        };
        let Some(provider) = providers.get(&key.provider_id) else {
            continue; // dangling provider
        };
        // `fetch_key_secrets` hands inactive rows through on purpose, so a
        // route entry naming a disabled or archived account is reported here
        // instead of vanishing as a dangling entry.
        let skip = if entry.paused {
            // Paused entries keep their full candidate identity for the trace,
            // but never dispatch and never count as a window skip. They do not
            // rest and do not touch the weighted schedule incarnation.
            Some(SkipReason::Paused)
        } else if !provider.enabled || !key.active() {
            Some(SkipReason::Disabled)
        } else if !serves_model(key, &entry.model) {
            Some(SkipReason::ModelNotAllowed)
        } else if !entry.is_available(&now) {
            // One candidate per entry, so one denied entry is one skip.
            window_skipped += 1;
            Some(SkipReason::WindowSkipped)
        } else {
            None
        };
        let candidate = make_candidate(key, secret, provider, entry);
        match skip {
            Some(reason) => excluded.push((candidate, reason)),
            None => candidates.push(candidate),
        }
    }
    Expansion {
        candidates,
        window_skipped,
        excluded,
    }
}

/// Build a Candidate for either the candidates or excluded list.
fn make_candidate(
    key: &Arc<ProviderKeyRow>,
    secret: &SecretString,
    provider: &ProviderRow,
    entry: &RouteEntry,
) -> Candidate {
    let model = entry.model.as_str();
    let (supported, default) = effort_support(key, model);
    Candidate {
        key: Arc::clone(key),
        // A key serving several entries shares its row and clones its secret
        // per candidate (each secret clone is its own zeroizing allocation;
        // route entries are few, and this runs once per request at resolve
        // time).
        secret: secret.clone(),
        provider: provider.clone(),
        upstream_model: model.to_owned(),
        route_alias: None, // set by the resolver, which owns the alias
        // The store's ensure rejects caps beyond i32::MAX; the try_from is a
        // belt-and-suspenders for rows written before that check existed.
        entry_cap: entry
            .max_concurrency
            .and_then(|cap| i32::try_from(cap).ok()),
        weight: entry.weight,
        supported_efforts: supported,
        default_effort: default,
        context_window: model_context(key, model),
        service_tier: entry.service_tier.unwrap_or_default(),
        fallback: entry.fallback,
    }
}
