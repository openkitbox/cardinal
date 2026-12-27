//! Thin relay ring: model resolution (direct `provider/model` or route alias) → ordered attempts
//! (same-protocol passthrough / cross-protocol translation) → response.
//! Gateway auth is an HTTP-surface hoop and lives in `api`, not here.

mod attempt;
mod attempt_log;
mod candidates;
mod dialects;
mod dispatch;
pub mod dispatcher;
mod failover;
pub mod ledger_writer;
pub(crate) mod optional;
mod ordering;
mod payload;
mod policy;
mod prepare;
mod price_cache;
mod prompt_cache;
mod resolution;
mod rest_cache;
mod rotate;
mod route_cache;
mod run;
mod smart;
pub mod smart_cache;
mod sticky;
mod streaming;
pub mod trace;
mod trace_build;
mod vendor_auth;
mod weighted;

pub use dispatcher::{
    AdmissionCaps, Assignment, CandidateCaps, CandidateState, DispatchDecision, DispatchEvent,
    DispatchRequest, SlotGuard, SlotKey,
};
// The one dialect predicate read outside this module: the OpenCode login flow
// refuses a provider whose host the console's tokens could not be minted for.
pub(crate) use dialects::is_opencode_upstream;
pub use failover::Failover;
pub use ledger_writer::{LedgerWriter, LedgerWriterHandle};
pub use price_cache::{PriceCache, PriceInput};
pub use prompt_cache::PromptCache;
pub use rest_cache::RestCache;
pub use rotate::RotateCursors;
pub use route_cache::RouteCache;
pub use smart::SmartVerdict;
pub use smart_cache::SmartCache;
pub(crate) use sticky::session_id_valid;
pub use sticky::{Pin, StickyPins};
pub use trace::{CandidateTrace, DispatchTrace, SkipReason, TraceRing};
// Constructing a public RelayRequest requires naming this type — re-export it
// so downstream callers (and tests) don't need their own `llm` dependency.
pub use crate::protocol::ProtocolId;

pub use dispatch::{DispatchDeps, DispatchOutcome, RelayRequest, dispatch};
pub(crate) use dispatch::{ExplicitSession, dispatch_http};
pub use policy::extract_effort;
pub(crate) use policy::missing_tier_price;
pub use run::dispatch_at;
