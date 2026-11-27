//! Routing trace wire contracts.

use jiff::Timestamp;

/// One candidate's trace entry: who it was and why it was/wasn't picked.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct CandidateTrace {
    pub key_label: String,
    pub provider_name: String,
    pub model: String,
    /// Why this candidate was skipped; None = it was tried.
    pub skipped: Option<SkipReason>,
    /// Quota verdict reason (empty when no snapshot data was available).
    pub smart_reason: String,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// Key disabled or archived, or provider disabled.
    Disabled,
    /// Entry is paused by the operator: kept in config, never dispatched.
    Paused,
    /// Entry's availability window denies this time.
    WindowSkipped,
    /// Key is resting (cooldown).
    Resting,
    /// Key's allowed_models doesn't include this model.
    ModelNotAllowed,
    /// Secret unreadable.
    SecretSkipped,
    /// Candidate's concurrency cap was full.
    ConcurrencyFull,
    /// Queue wait timed out.
    QueueTimeout,
}

/// One dispatch's full routing trace.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct DispatchTrace {
    pub request_id: String,
    pub model: String,
    pub alias: Option<String>,
    pub strategy: String,
    pub candidates: Vec<CandidateTrace>,
    pub ts: Timestamp,
}
