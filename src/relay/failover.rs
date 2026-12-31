//! Failure taxonomy: classify one attempt's failure into failover policy —
//! whether to fail over, how long to rest the key, and whether the key is even
//! at fault. Transport stays facts-only (status + bounded error body); all
//! word-table interpretation lives here.
//!
//! Word tables: bilingual (English/Chinese), case-insensitive, compiled once,
//! trimmed to the key-centric model. A RATE table
//! (`rate.?limit|too many requests|per.?(second|sec|minute|min)\b|\b[rt]pm\b|
//! 频率|太频繁`) is documentary only: a 429 whose body carries no quota words IS
//! a short rate limit, so the classifier never needs to look those words up.
//! The 429 short-rate family is split by the pure concurrency classifier in
//! `opencode::go`: concurrency refusals back off on a shorter capped ladder
//! than generic rate limits. Both keep a per-key rate-failure streak whose
//! bump only happens when no rest already covers the account.

use std::sync::OnceLock;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};

use regex::Regex;

use super::optional;
use super::smart;
use crate::protocol::openai_responses::ResponsesFailureDiagnostic;
use crate::protocol::{ProtocolError, Terminal};
use crate::quota::KeyQuota;
use crate::quota::OpencodeStatusKind;
use crate::upstream::cursor_tokens::CursorTokenError;
use crate::upstream::kiro_tokens::KiroTokenError;
use crate::upstream::openai_tokens::OpenaiTokenError;
use crate::upstream::opencode_tokens::OpencodeTokenError;
use crate::upstream::transport::TransportError;
use crate::upstream::workbuddy_tokens::WorkbuddyTokenError;
use crate::upstream::zcode_tokens::ZcodeTokenError;

/// Mapping transport failures → protocol error codes is orchestration policy, owned by the relay layer;
/// upstream only reports transport facts and knows nothing about protocol error taxonomy.
fn as_protocol_error(error: &TransportError) -> ProtocolError {
    match error {
        TransportError::Connect => ProtocolError::UpstreamError,
        TransportError::Timeout => ProtocolError::UpstreamTimeout,
        TransportError::Status { status, .. } => match status {
            401 | 403 => ProtocolError::UpstreamAuthenticationFailed,
            429 => ProtocolError::UpstreamRateLimited,
            _ => ProtocolError::UpstreamError,
        },
        TransportError::BodyTooLarge | TransportError::InvalidBody | TransportError::ClientGone => {
            ProtocolError::InvalidUpstreamResponse
        }
    }
}

/// The failure of one attempt. `Protocol` means the request itself is at fault.
#[derive(Debug)]
pub enum AttemptError {
    Transport(TransportError),
    /// The stream's upstream died before the pump's commit point (the 200
    /// headers were out but nothing reached the client): the attempt may fail
    /// over invisibly. It classifies as the connection/timeout family —
    /// [`Failure::Other`] — so a pre-commit abort rests and retries exactly
    /// like a mid-read transport error.
    AbortedStream,
    /// The upstream explicitly reported a terminal failure, either before a
    /// stream committed or in a non-streaming response. This is a vendor
    /// verdict, not a transport failure, so do not retry on another candidate.
    UpstreamTerminal {
        terminal: Terminal,
        /// Admin ledger only; populated only for pre-commit Codex SSE failures.
        codex_diagnostic: Option<ResponsesFailureDiagnostic>,
    },
    /// The candidate's Kiro OIDC credential could not produce a bearer (lazy
    /// refresh failed) or the runtime host did not match the credential's
    /// region. Carries the token module's own verdict — never a token — so the
    /// relay can skip a dead account without either blaming the request or
    /// forwarding a token-plane error to the client.
    KiroTokenError(KiroTokenError),
    /// The candidate's OpenCode account credential could not produce a bearer
    /// (a lazily refreshed token pair, or the row itself). Same contract as
    /// [`Self::KiroTokenError`]: the token module's own verdict — never a token.
    OpencodeTokenError(OpencodeTokenError),
    /// The candidate's Cursor credential could not produce a bearer. Same
    /// contract as [`Self::KiroTokenError`]: a verdict, never a token.
    CursorTokenError(CursorTokenError),
    /// The candidate's OpenAI Codex account credential could not produce a
    /// bearer. Same contract as [`Self::KiroTokenError`]: a verdict, never a
    /// token.
    OpenaiTokenError(OpenaiTokenError),
    /// The candidate's WorkBuddy account credential could not produce a bearer.
    WorkbuddyTokenError(WorkbuddyTokenError),
    /// The candidate's ZCode account credential could not produce a PAT/JWT.
    /// Carries a verdict only — never a token, URL or vendor message.
    ZcodeTokenError(ZcodeTokenError),
    Protocol(ProtocolError),
}

impl From<TransportError> for AttemptError {
    fn from(error: TransportError) -> Self {
        Self::Transport(error)
    }
}

impl AttemptError {
    /// The HTTP status the client sees (the failure of the last attempt, or a
    /// non-transferable failure). A status-bearing transport error shows the
    /// upstream's own code — collapsing 404/503 to 502 would hide the vendor's
    /// actual verdict from the caller and the request log. A non-error status
    /// (an unfollowed 3xx) is no verdict to forward: the client gets 502.
    pub fn client_status(&self) -> u16 {
        match self {
            Self::Transport(TransportError::Status { status, .. }) if *status >= 400 => *status,
            Self::Transport(error) => as_protocol_error(error).status(),
            // An abort only ever surfaces when every candidate died pre-commit: the
            // upstream family, not the request's fault.
            Self::AbortedStream => ProtocolError::UpstreamError.status(),
            Self::UpstreamTerminal { .. } => ProtocolError::UpstreamError.status(),
            Self::KiroTokenError(error) => error.client_status(),
            Self::OpencodeTokenError(error) => error.client_status(),
            Self::CursorTokenError(error) => error.client_status(),
            Self::OpenaiTokenError(error) => error.client_status(),
            Self::WorkbuddyTokenError(_) => ProtocolError::UpstreamAuthenticationFailed.status(),
            Self::ZcodeTokenError(error) => error.client_status(),
            Self::Protocol(error) => error.status(),
        }
    }

    /// The status a ledger row records. Same as [`Self::client_status`] except
    /// for [`TransportError::ClientGone`]: the 502 it maps to ("invalid upstream
    /// response") would blame the vendor for a request that died because the
    /// caller left, so the row carries nginx's 499 client-closed verdict.
    /// Salvo clamps 499 to 500 for the (already disconnected) client, so this
    /// is a record, not a wire status.
    pub fn ledger_status(&self) -> u16 {
        match self {
            Self::Transport(TransportError::ClientGone) => 499,
            other => other.client_status(),
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::Transport(error) => as_protocol_error(error).code(),
            Self::AbortedStream => ProtocolError::UpstreamError.code(),
            Self::UpstreamTerminal { .. } => ProtocolError::UpstreamError.code(),
            Self::KiroTokenError(error) => error.code(),
            Self::OpencodeTokenError(error) => error.code(),
            Self::CursorTokenError(error) => error.code(),
            Self::OpenaiTokenError(error) => error.code(),
            Self::WorkbuddyTokenError(_) => ProtocolError::UpstreamAuthenticationFailed.code(),
            Self::ZcodeTokenError(error) => error.code(),
            Self::Protocol(error) => error.code(),
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::Transport(error) => error.to_string(),
            Self::AbortedStream => "upstream stream died before the response committed".to_owned(),
            Self::UpstreamTerminal { terminal, .. } => {
                format!("upstream stream ended with an explicit {terminal:?} terminal")
            }
            // Safe to surface: the token error carries no OAuth material.
            Self::KiroTokenError(error) => error.to_string(),
            Self::OpencodeTokenError(error) => error.to_string(),
            Self::CursorTokenError(error) => error.to_string(),
            Self::OpenaiTokenError(error) => error.to_string(),
            Self::WorkbuddyTokenError(error) => error.to_string(),
            Self::ZcodeTokenError(error) => error.to_string(),
            Self::Protocol(ProtocolError::ToolPairingUnrepresentable) => {
                "the request contains tool results that cannot be paired safely".to_owned()
            }
            Self::Protocol(ProtocolError::TranslationLossUnrepresentable) => {
                "the request contains thinking or tool-result content that cannot be translated safely".to_owned()
            }
            Self::Protocol(error) => format!("{error:?}"),
        }
    }

    /// The admin ledger may show the allowlisted Codex diagnostic; the client
    /// response and dispatch tracing continue to use [`Self::message`].
    pub(super) fn ledger_message(&self) -> String {
        match self {
            Self::UpstreamTerminal {
                codex_diagnostic: Some(diagnostic),
                ..
            } => diagnostic.ledger_message(),
            _ => self.message(),
        }
    }

    /// The upstream `Retry-After` ask as a wall-clock duration, for in-place
    /// retry pauses.
    pub fn retry_after_duration(&self) -> Option<std::time::Duration> {
        match self {
            Self::Transport(error) => error
                .retry_after()
                .and_then(|d| std::time::Duration::try_from(d).ok()),
            Self::KiroTokenError(error) => error
                .retry_after()
                .and_then(|d| std::time::Duration::try_from(d).ok()),
            _ => None,
        }
    }

    /// Whether the attempt failed with the upstream's own HTTP 429. The
    /// OpenCode Go failure path refreshes that account's exact status on this
    /// verdict, so the check stays beside the failure taxonomy.
    #[must_use]
    pub fn is_rate_limited(&self) -> bool {
        matches!(
            self,
            Self::Transport(TransportError::Status { status: 429, .. })
        )
    }
}

/// Where a quota refusal's reset timestamp came from. A body-derived reset is
/// untrusted vendor prose and is capped at [`MAX_QUOTA_REST`]; a reading from
/// the vendor's own status endpoint is trusted up to
/// [`MAX_TRUSTED_QUOTA_REST`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaResetSource {
    Body,
    TrustedStatus,
}

/// Which 429 family the upstream answered. Both are short rate limits (no
/// exhausted allowance); concurrency refusals are transient capacity verdicts
/// and back off on a shorter, lower-capped schedule than generic rate limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitKind {
    Generic,
    Concurrency,
}

/// Why one attempt failed, as failover policy sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// Out of money: rest 30min.
    Credit,
    /// Plan allowance used up: rest until a vendor-stated reset time when the
    /// refusal carries one (body timestamp, reset header, or Retry-After —
    /// precedence in that order), capped at [`MAX_QUOTA_REST`] for body-derived
    /// resets and [`MAX_TRUSTED_QUOTA_REST`] for trusted status readings;
    /// 15min when it says nothing of when.
    Quota {
        reset_until: Option<Timestamp>,
        source: QuotaResetSource,
    },
    /// Short rate limit: rest an explicit Retry-After (≤30min), else
    /// exponential backoff off the per-key rate-failure streak (generic 5s
    /// doubling to 300s, concurrency 2s doubling to 30s).
    Rate {
        retry_after: Option<SignedDuration>,
        kind: RateLimitKind,
    },
    /// The plan/channel does not serve THIS model: fail over, rest the
    /// (key, model) pair for a fixed 15min (deliberately NOT parsed from any
    /// resets_at the body may carry — the pairing matters
    /// more than the duration). The key's other models stay usable.
    Unserved,
    /// Neither the key nor the model is at fault (request shape / channel
    /// refusal): fail over, rest NOBODY.
    Blameless,
    /// The request itself is at fault (plain 400/413/422, overflow, odd 4xx):
    /// do NOT fail over, rest nobody, return to the client.
    Request,
    /// Everything else transferable (connect, timeout, 5xx, 408, 401/403/404,
    /// body too large/invalid): rest 1min, doubling per consecutive failure, cap 10min.
    Other,
}

/// How one account handles failure cooldowns, from its
/// `gateway_provider_keys.ignore_errors` column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CooldownPolicy {
    /// Rest the account according to each failure class's schedule and fail
    /// over. The default.
    Normal,
    /// Never rest this account or advance its failure/rate streaks for any
    /// failure class; 429 short rate limits still retry in place before failing
    /// over with the account still eligible.
    IgnoreErrors,
}

impl Failure {
    /// Transferable = another candidate might succeed: everything but `Request`.
    #[must_use]
    pub fn transferable(&self) -> bool {
        !matches!(self, Self::Request)
    }

    /// How many in-place retries this failure earns on its candidate. Under
    /// `Normal`, a rate limit rests the account and moves on immediately: the
    /// account is cooling down, and a same-account resend would only spend the
    /// remaining budget against the vendor's limit. An `IgnoreErrors` account
    /// does not rest, so it retries Rate ×3 at any position (failing over at
    /// once would make the setting a no-op for every candidate but the last).
    /// The last candidate still retries Other ×2 — nothing else is left to try.
    #[must_use]
    pub fn in_place_retries(&self, is_last: bool, policy: CooldownPolicy) -> u32 {
        match (self, is_last, policy) {
            (Self::Rate { .. }, _, CooldownPolicy::IgnoreErrors) => 3,
            (Self::Other, true, _) => 2,
            _ => 0,
        }
    }

    /// Whether this failure must advance the key's failure generation so an
    /// old in-flight success cannot clear the newer streak. Every key-blaming
    /// class counts (Quota/Credit/Unserved/Other and every Rate, coalesced or
    /// not); [`Self::Blameless`] and [`Self::Request`] leave the generation
    /// alone because neither blames the account.
    #[must_use]
    pub fn marks_failure_generation(&self) -> bool {
        !matches!(self, Self::Blameless | Self::Request)
    }

    /// Whether this failure advances the key's consecutive (`Other`) failure
    /// streak. Only a `Normal` `Other` failure does: `IgnoreErrors` never cools
    /// or escalates backoff.
    #[must_use]
    pub fn advances_consecutive_streak(&self, policy: CooldownPolicy) -> bool {
        matches!(self, Self::Other) && policy == CooldownPolicy::Normal
    }

    /// Whether this failure advances the key's rate-failure streak. Only a
    /// `Normal` rate limit with no active account rest does: a same-wave 429
    /// behind an active cooldown must not escalate the backoff again, and
    /// `IgnoreErrors` never rests a rate limit.
    #[must_use]
    pub fn advances_rate_streak(&self, policy: CooldownPolicy, has_active_rest: bool) -> bool {
        matches!(self, Self::Rate { .. }) && policy == CooldownPolicy::Normal && !has_active_rest
    }

    /// Whether this failure may extend a rest covering its target.
    /// Default rate backoff stands down (same-wave coalescing); an
    /// explicit Retry-After or a trusted quota reset may still lengthen it.
    #[must_use]
    pub fn may_extend_active_rest(&self, policy: CooldownPolicy) -> bool {
        match self {
            Self::Rate {
                retry_after: None, ..
            } if policy == CooldownPolicy::Normal => false,
            Self::Rate { .. } => true,
            Self::Quota { .. } => true,
            Self::Credit | Self::Unserved | Self::Blameless | Self::Request | Self::Other => true,
        }
    }

    /// Only an unserved model rests separately. Use the same scope when
    /// checking for a covering rest and publishing the new deadline.
    pub(super) fn rest_model<'a>(&self, model: &'a str) -> Option<&'a str> {
        matches!(self, Self::Unserved).then_some(model)
    }

    /// The cooldown duration; `None` = rest nobody. `consecutive_failures` is the
    /// key's consecutive-failure counter (after this bump) and only `Other` uses
    /// it. `rate_failures` is the key's rate-limit streak (after this bump) and
    /// only `Rate` default backoff uses it (an explicit Retry-After ignores the
    /// streak). `now` anchors the Quota reset cap. Under `IgnoreErrors`, every
    /// variant returns `None`.
    pub(super) fn rest_duration(
        &self,
        policy: CooldownPolicy,
        consecutive_failures: u32,
        rate_failures: u32,
        now: Timestamp,
    ) -> Option<SignedDuration> {
        if policy == CooldownPolicy::IgnoreErrors {
            return None;
        }
        match self {
            Self::Credit => Some(SignedDuration::from_mins(30)),
            Self::Quota {
                reset_until,
                source,
            } => Some(match *reset_until {
                // A vendor reset is trusted up to the cap for its provenance;
                // past that the timestamp is wrong and the 15min re-probe is
                // the honest answer.
                Some(t) if t > now => {
                    let cap = match source {
                        QuotaResetSource::Body => MAX_QUOTA_REST,
                        QuotaResetSource::TrustedStatus => MAX_TRUSTED_QUOTA_REST,
                    };
                    (t - now).min(cap)
                }
                _ => SignedDuration::from_mins(15),
            }),
            Self::Rate {
                retry_after: Some(d),
                ..
            } => Some((*d).min(SignedDuration::from_mins(30))),
            Self::Rate {
                retry_after: None,
                kind,
            } => Some(match kind {
                RateLimitKind::Generic => backoff_duration(5, 300, rate_failures),
                RateLimitKind::Concurrency => backoff_duration(2, 30, rate_failures),
            }),
            Self::Unserved => Some(SignedDuration::from_mins(15)),
            Self::Blameless | Self::Request => None,
            Self::Other => {
                let shift = consecutive_failures.saturating_sub(1).min(10);
                Some(SignedDuration::from_mins(1i64 << shift).min(SignedDuration::from_mins(10)))
            }
        }
    }
}

fn backoff_duration(base_secs: i64, cap_secs: i64, failures: u32) -> SignedDuration {
    let shift = failures.saturating_sub(1).min(16);
    let secs = base_secs.saturating_mul(1i64 << shift).min(cap_secs);
    SignedDuration::from_secs(secs)
}

// ---------- word tables ----------

/// Out of money. English words carry word boundaries — bare substrings like
/// "billing" would otherwise turn a 500 "internal error in billing service"
/// into a 30-minute rest of a healthy key.
const CREDIT: &str = r"\binsufficient.?(balance|credit|funds?)\b|\bbalance\b|\bbilling\b|\barrears?\b|\boverdue\b|余额|欠费|充值|账户.*(不足|停)";
/// The "broke" subset: on a 429, credit only counts when the body also says one of these.
const BROKE: &str = r"余额不足|欠费|请充值|\binsufficient.?(balance|credit|funds?)\b";
/// Plan allowance used up. `exceeded` is tied to `plan` (not `limit`) so a
/// context-length 400 ("exceeded the maximum length limit") stays a Request.
const QUOTA: &str = r"quota|usage.?limit|out of budget|budget (exceeded|exhausted)|limit.?reached|hit your .*limit|limit.{0,24}resets|exceeded.*plan|per.?(day|week|month)|\bdaily\b|\bweekly\b|\bmonthly\b|resource.?exhausted|usage_limit_reached|额度|用量|套餐|上限|限额已用完";
/// The key/channel does not serve this model.
const UNSERVED: &str = r"model.{0,80}(not (supported|accessible|available|found|enabled|allowed)|unsupported|does ?n[o']t exist|unknown|invalid)|(no such|unknown|invalid|unsupported) model|model_not_found|模型.{0,12}(不存在|不支持|无权|未开通)";
/// The channel rejected the request shape (not the request itself).
const SHAPE: &str = r"failed to deserialize|unknown (item |content |input )?(type|variant|field|parameter)|unknown_parameter|unrecognized (request argument|field|parameter)|extra (inputs|fields) are not permitted|additional properties are not allowed";
/// The channel refuses us outright.
const REFUSED: &str = r"unapproved channel|illegal api invocation";

/// Word tables, compiled once. The patterns are compile-time constants; a pattern
/// that somehow failed to compile degrades its family to never-match instead of
/// panicking on a request path (classification is best-effort evidence, and the
/// status-only rules still apply).
struct Tables {
    credit: Option<Regex>,
    broke: Option<Regex>,
    quota: Option<Regex>,
    unserved: Option<Regex>,
    shape: Option<Regex>,
    refused: Option<Regex>,
}

fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let compile = |pattern: &str| Regex::new(&format!("(?i){pattern}")).ok();
        Tables {
            credit: compile(CREDIT),
            broke: compile(BROKE),
            quota: compile(QUOTA),
            unserved: compile(UNSERVED),
            shape: compile(SHAPE),
            refused: compile(REFUSED),
        }
    })
}

fn hits(table: &Option<Regex>, text: &str) -> bool {
    table.as_ref().is_some_and(|re| re.is_match(text))
}

/// Classify one attempt's failure. The body is scanned once (families run in
/// priority order against the lossy-borrowed text); this is the error path.
pub fn classify(error: &AttemptError) -> Failure {
    let (status, retry_after_raw, reset_header_raw, body) = match error {
        AttemptError::Transport(TransportError::Status {
            status,
            retry_after,
            reset_header,
            body,
        }) => (
            *status,
            retry_after.as_deref(),
            reset_header.as_deref(),
            body.as_ref(),
        ),
        // Non-status transport failures (connect, timeout, body too large/invalid,
        // client gone). `ClientGone` IS constructed today (a streaming hold can end
        // because the client left), but dispatch special-cases it before classify:
        // no cool-down, no counter, no failover. The `Other` mapping here stays as
        // a defensive fallback should a future call site skip the special case.
        AttemptError::Transport(_) => return Failure::Other,
        // Pre-commit stream abort: the upstream died before producing anything —
        // the connection/timeout family, resting and retrying like a mid-read error.
        AttemptError::AbortedStream => return Failure::Other,
        AttemptError::UpstreamTerminal { .. } => return Failure::Request,
        // The credential plane, not the request: a dead refresh token (or a
        // runtime host that contradicts its region) is permanent — fail over
        // without resting or blaming anybody; the account needs a re-import,
        // which is the operator's call, not a backoff's. Everything temporary
        // (429, 5xx, timeout, unreachable) follows the existing transient
        // policy, and a 429 keeps its Retry-After.
        AttemptError::KiroTokenError(error) => {
            return match error {
                KiroTokenError::Invalidated
                | KiroTokenError::MissingCredential
                | KiroTokenError::EndpointMismatch => Failure::Blameless,
                KiroTokenError::Status {
                    status: 429,
                    retry_after,
                } => Failure::Rate {
                    retry_after: retry_after
                        .as_deref()
                        .and_then(crate::upstream::transport::parse_retry_after),
                    kind: RateLimitKind::Generic,
                },
                _ => Failure::Other,
            };
        }
        // Same credential-plane rule for an OpenCode account: a dead grant (or a
        // missing row) needs a new login — fail over, rest nobody. A store
        // failure and a console hiccup are both transient: the credential may
        // well be fine, so the key rests like any other transport failure.
        AttemptError::OpencodeTokenError(error) => {
            return match error {
                OpencodeTokenError::Missing | OpencodeTokenError::Expired => Failure::Blameless,
                OpencodeTokenError::Store
                | OpencodeTokenError::Transport
                | OpencodeTokenError::Client => Failure::Other,
            };
        }
        // Same policy for a Cursor account: a dead credential is permanent and
        // blameless; everything else is a transient credential-plane failure.
        AttemptError::CursorTokenError(error) => {
            return if error.is_permanent() {
                Failure::Blameless
            } else {
                Failure::Other
            };
        }
        // Same policy for an OpenAI Codex account: a dead grant (or a missing
        // row) needs a new login; storage and issuer hiccups are transient.
        AttemptError::OpenaiTokenError(error) => {
            return match error {
                OpenaiTokenError::Missing | OpenaiTokenError::Expired => Failure::Blameless,
                OpenaiTokenError::Store
                | OpenaiTokenError::Transport
                | OpenaiTokenError::Client => Failure::Other,
            };
        }
        AttemptError::WorkbuddyTokenError(error) => {
            return match error {
                WorkbuddyTokenError::Missing | WorkbuddyTokenError::Expired => Failure::Blameless,
                WorkbuddyTokenError::Refresh => Failure::Other,
            };
        }
        // A ZCode login that cannot mint a token needs a new login; store,
        // network and vendor hiccups are transient and may fail over.
        AttemptError::ZcodeTokenError(error) => {
            return if error.is_permanent() {
                Failure::Blameless
            } else {
                Failure::Other
            };
        }
        // Request-shape problems: the request itself is at fault.
        AttemptError::Protocol(
            ProtocolError::ToolPairingUnrepresentable
            | ProtocolError::TranslationLossUnrepresentable,
        ) => {
            return Failure::Blameless;
        }
        AttemptError::Protocol(_) => return Failure::Request,
    };
    let now = Timestamp::now();
    let retry_after = retry_after_raw.and_then(crate::upstream::transport::parse_retry_after);
    let header_reset =
        reset_header_raw.and_then(|raw| crate::upstream::transport::parse_reset_header(raw, now));
    let text = String::from_utf8_lossy(body);
    let tables = tables();
    let credit = hits(&tables.credit, &text);
    let broke = hits(&tables.broke, &text);
    let quota = hits(&tables.quota, &text);
    let unserved = hits(&tables.unserved, &text);
    let shape = hits(&tables.shape, &text);
    let refused = hits(&tables.refused, &text);

    // 2. Out of money: 402 always; credit words only on 400/403 (a 5xx mentioning
    // "billing" is an internal error, not a credit failure); on a 429 only the
    // broke subset counts. Quota words outrank credit's bare "billing": a
    // "monthly usage limit for this billing cycle" refusal is a full plan, not
    // an empty wallet.
    if status == 402
        || (credit && !quota && matches!(status, 400 | 403))
        || (status == 429 && broke)
    {
        return Failure::Credit;
    }
    // 3. The plan/channel does not serve this model: cool the (key, model) pair,
    // never the whole key — a route may hang several models on one key.
    if matches!(status, 400 | 403 | 404 | 422) && unserved && !quota && !refused {
        return Failure::Unserved;
    }
    // 4. The channel rejected the request shape.
    if matches!(status, 400 | 422) && shape && !quota && !unserved && !refused {
        return Failure::Blameless;
    }
    // 5. The channel refuses us outright.
    if refused {
        return Failure::Blameless;
    }
    // 6. A 429 is a short rate limit unless the body carries quota words. Quota
    //    rest evidence ladder: a body
    //    reset beats a reset header beats Retry-After — the more the vendor
    //    named the actual window end, the more precisely we sit out. Rate only
    //    trusts a header ask, capped at 30min.
    if status == 429 {
        return if quota {
            Failure::Quota {
                reset_until: body_reset(&text, now).or(header_reset).or_else(|| {
                    retry_after
                        .and_then(|d| now.checked_add(d.min(SignedDuration::from_hours(1))).ok())
                }),
                source: QuotaResetSource::Body,
            }
        } else {
            rate_failure(&text, retry_after, header_reset, now)
        };
    }
    // 7. Quota words on any other status.
    if quota {
        return Failure::Quota {
            reset_until: body_reset(&text, now).or(header_reset).or_else(|| {
                retry_after.and_then(|d| now.checked_add(d.min(SignedDuration::from_hours(1))).ok())
            }),
            source: QuotaResetSource::Body,
        };
    }
    // 8. Transferable statuses: auth-ish, request timeout, server errors, and
    //    any non-2xx outside 4xx (an unfollowed 3xx redirect is the upstream's
    //    doing, not the request's).
    if matches!(status, 401 | 403 | 404 | 408) || !(400..500).contains(&status) {
        return Failure::Other;
    }
    // 9. Everything else (plain 400/413/422, any other 4xx): the request itself.
    Failure::Request
}

/// The most a body-derived quota reset is trusted (a week's window plus a
/// day over). Enforced in `Failure::rest_duration`.
pub const MAX_QUOTA_REST: SignedDuration = SignedDuration::from_hours(24 * 8);

/// The most a trusted vendor-status quota reset is trusted (a month's window
/// plus a little slack for a next-period reading). Enforced in
/// `Failure::rest_duration`.
pub const MAX_TRUSTED_QUOTA_REST: SignedDuration = SignedDuration::from_hours(24 * 32);

/// A Retry-After-derived deadline capped before the timestamp add: an absurd
/// header saturates `parse_retry_after` near `i64::MAX`, and adding that to
/// `now` would overflow. The cap is the trusted quota ceiling because the
/// longest consumer is a quota reset extended by Retry-After.
#[must_use]
pub fn retry_after_deadline(now: Timestamp, retry_after: SignedDuration) -> Option<Timestamp> {
    now.checked_add(retry_after.min(MAX_TRUSTED_QUOTA_REST))
        .ok()
}

/// A short-rate 429 verdict: missing quota words, the vendor's reset header
/// ladder (Retry-After over reset header), and the concurrency/generic family.
/// The body text is only asked one question here — is this the concurrency
/// refusal — through the pure classifier in `opencode::go`.
fn rate_failure(
    text: &str,
    retry_after: Option<SignedDuration>,
    header_reset: Option<Timestamp>,
    now: Timestamp,
) -> Failure {
    let kind = if crate::opencode::is_concurrency_limit(text) {
        RateLimitKind::Concurrency
    } else {
        RateLimitKind::Generic
    };
    Failure::Rate {
        retry_after: retry_after
            .or_else(|| header_reset.map(|t| (t - now).min(SignedDuration::from_mins(30)))),
        kind,
    }
}

/// Rebuild the short-rate verdict for a 429 attempt. Used when a live vendor
/// status read proves no allowance window is exhausted, so body quota words
/// (if any) do not earn a quota rest.
#[must_use]
pub fn rate_failure_for_429(error: &AttemptError) -> Option<Failure> {
    let AttemptError::Transport(TransportError::Status {
        status: 429,
        retry_after,
        reset_header,
        body,
    }) = error
    else {
        return None;
    };
    let now = Timestamp::now();
    let retry_after = retry_after
        .as_deref()
        .and_then(crate::upstream::transport::parse_retry_after);
    let header_reset = reset_header
        .as_deref()
        .and_then(|raw| crate::upstream::transport::parse_reset_header(raw, now));
    let text = String::from_utf8_lossy(body);
    Some(rate_failure(&text, retry_after, header_reset, now))
}

/// A quota refusal's own word of when the allowance returns: Claude Code's
/// "usage limit reached|<unix>" in the message text, the ChatGPT-style JSON
/// `error.resets_at` / `error.resets_in_seconds`, or Google's
/// `error.details[].retryDelay` ("26s"). Absolutize at `now`; past resets
/// count as no word at all.
fn body_reset(text: &str, now: Timestamp) -> Option<Timestamp> {
    static RESETS_WORDS: OnceLock<Option<Regex>> = OnceLock::new();
    if let Some(t) = RESETS_WORDS
        .get_or_init(|| Regex::new(r"(?i)limit reached\|(\d{9,13})\b").ok())
        .as_ref()
        && let Some(m) = t.captures(text)
        && let Ok(n) = m[1].parse::<i64>()
    {
        let (n, unit) = if n > 1_000_000_000_000 {
            (n, "ms")
        } else {
            (n, "s")
        };
        let t = if unit == "ms" {
            Timestamp::from_millisecond(n).ok()
        } else {
            Timestamp::from_second(n).ok()
        };
        if let Some(t) = t
            && t > now
        {
            return Some(t);
        }
    }
    if !text.contains("resets_at")
        && !text.contains("resets_in_seconds")
        && !text.contains("retryDelay")
    {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let error = value.get("error")?;
    if let Some(at) = error.get("resets_at").and_then(serde_json::Value::as_i64)
        && let Some(t) = Timestamp::from_second(at).ok()
        && t > now
    {
        return Some(t);
    }
    if let Some(secs) = error
        .get("resets_in_seconds")
        .and_then(serde_json::Value::as_i64)
        && secs > 0
    {
        return now
            .checked_add(SignedDuration::from_secs(secs.min(i64::MAX / 2)))
            .ok();
    }
    if let Some(delay) = error
        .get("details")
        .and_then(serde_json::Value::as_array)
        .and_then(|details| {
            details
                .iter()
                .find_map(|d| d.get("retryDelay"))
                .and_then(|d| d.as_str())
        })
    {
        return crate::upstream::transport::parse_reset_header(delay, now).filter(|t| *t > now);
    }
    None
}

/// Per-key failure streaks, identity = the key alone. Two independent
/// counters: `consecutive` drives `Other` backoff and `rate` drives 429 rate
/// backoff. Every key-blaming failure advances the key's generation (see
/// [`Failure::marks_failure_generation`]: Blameless and Request are excluded);
/// a success may clear the streaks only when no newer failure was recorded
/// since the attempt began, so an old in-flight success cannot reset a newer
/// failure's backoff level. Entries are kept after clearing (with zero
/// counters) so the generation stays monotonic. Deleting a key may leave a
/// stale entry here until the process restarts — negligible.
pub struct Failures {
    entries: dashmap::DashMap<i64, FailureEntry>,
}

#[derive(Default)]
struct FailureEntry {
    consecutive: u32,
    rate: u32,
    generation: u64,
}

impl Failures {
    pub fn new() -> Self {
        Self {
            entries: dashmap::DashMap::new(),
        }
    }

    /// The key's current failure generation. Capture this before the attempt;
    /// a success clears only when it is still the current value.
    pub fn generation(&self, key_id: i64) -> u64 {
        self.entries
            .get(&key_id)
            .map_or(0, |entry| entry.generation)
    }

    /// Record one more consecutive (`Other`) failure, returning the new count
    /// (1-based).
    pub fn bump(&self, key_id: i64) -> u32 {
        let mut entry = self.entries.entry(key_id).or_default();
        entry.consecutive = entry.consecutive.saturating_add(1);
        entry.generation = entry.generation.wrapping_add(1);
        entry.consecutive
    }

    /// Record one more short-rate failure, returning the new streak (1-based).
    pub fn bump_rate(&self, key_id: i64) -> u32 {
        let mut entry = self.entries.entry(key_id).or_default();
        entry.rate = entry.rate.saturating_add(1);
        entry.generation = entry.generation.wrapping_add(1);
        entry.rate
    }

    /// Advance the key's failure generation without touching either streak.
    /// Called for every key-blaming failure at the start of the error path so
    /// a success captured before it cannot clear a newer failure.
    pub fn mark_failure(&self, key_id: i64) {
        let mut entry = self.entries.entry(key_id).or_default();
        entry.generation = entry.generation.wrapping_add(1);
    }

    /// The key's current rate-failure streak (0 when none).
    pub fn rate_streak(&self, key_id: i64) -> u32 {
        self.entries.get(&key_id).map_or(0, |entry| entry.rate)
    }

    /// Reset both streaks only if the generation captured before the attempt
    /// is still current (no newer failure landed meanwhile).
    pub fn clear_if_unchanged(&self, key_id: i64, generation: u64) -> bool {
        match self.entries.get_mut(&key_id) {
            Some(mut entry) if entry.generation == generation => {
                entry.consecutive = 0;
                entry.rate = 0;
                true
            }
            Some(_) => false,
            None => generation == 0,
        }
    }

    /// Reset the streaks unconditionally (admin "clear cooldown"). The
    /// generation is kept so in-flight successes stay harmless.
    pub fn clear(&self, key_id: i64) {
        if let Some(mut entry) = self.entries.get_mut(&key_id) {
            entry.consecutive = 0;
            entry.rate = 0;
        }
    }
}

impl Default for Failures {
    fn default() -> Self {
        Self::new()
    }
}

/// Failover state owned by the core: the consecutive-failure
/// registry plus the last-candidate retry pause base (test-injectable).
pub struct Failover {
    failures: Failures,
    /// Per-key failure-path rest gates: checking an active rest, advancing the
    /// failure/rate streaks and publishing the new rest is one critical
    /// section per key, so simultaneous 429s cannot all escalate the ladder.
    rest_gates: dashmap::DashMap<i64, std::sync::Arc<tokio::sync::Mutex<()>>>,
    /// Learned per-upstream optional-field refusals (`relay::optional`).
    unfit: optional::Unfit,
    /// Base of the last-candidate retry pause schedule (pause = base << attempt).
    retry_pause: Duration,
}

impl Failover {
    pub fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            failures: Failures::new(),
            rest_gates: dashmap::DashMap::new(),
            unfit: optional::Unfit::new(),
            retry_pause: Duration::from_secs(1),
        })
    }

    pub fn failures(&self) -> &Failures {
        &self.failures
    }

    /// Serialize the failure-path rest decision for one key. Held only across
    /// the active-rest check, streak bump and rest publication — never across
    /// request sending or another key's work.
    pub async fn lock_rest(&self, key_id: i64) -> tokio::sync::OwnedMutexGuard<()> {
        let gate = self
            .rest_gates
            .entry(key_id)
            .or_insert_with(|| std::sync::Arc::new(tokio::sync::Mutex::new(())))
            .clone();
        gate.lock_owned().await
    }

    pub fn unfit(&self) -> &optional::Unfit {
        &self.unfit
    }

    pub fn retry_pause(&self) -> Duration {
        self.retry_pause
    }

    /// Test hook: shrink the last-candidate retry pause.
    #[doc(hidden)]
    pub fn set_retry_pause(&mut self, pause: Duration) {
        self.retry_pause = pause;
    }
}

/// Refine an OpenCode Go 429 verdict from the freshly refreshed quota reading.
/// An exhausted-window reset is a trusted quota rest for every status kind
/// (including the usage fallback behind `NoWindows` or `Unavailable`);
/// Retry-After may extend it, and the 32-day cap still applies. An exhausted
/// window without a valid future reset, or an unavailable subscription
/// (`NoWindows` or `active_until` already past), becomes a conservative
/// 15-minute quota fallback. Only a meter status that shows no exhaustion and
/// a live subscription downgrades a body quota word to the short
/// rate/concurrency path. An unavailable status with no exhausted window keeps
/// the body classification.
#[must_use]
pub fn refine_opencode_go_failure(
    failure: Failure,
    status: OpencodeStatusKind,
    quota: Option<&KeyQuota>,
    active_until: Option<Timestamp>,
    retry_after: Option<SignedDuration>,
    short_failure: Failure,
    now: Timestamp,
) -> Failure {
    let windows = quota.map_or(&[][..], |quota| quota.windows.as_slice());
    if let Some(reset) = smart::exhausted_reset(windows, now) {
        // A later valid Retry-After extends the status's reset time.
        let retry_deadline = retry_after.and_then(|duration| retry_after_deadline(now, duration));
        let until = retry_deadline.map_or(reset, |retry| reset.max(retry));
        return Failure::Quota {
            reset_until: Some(until),
            source: QuotaResetSource::TrustedStatus,
        };
    }
    if smart::has_exhausted_window(windows) {
        return Failure::Quota {
            reset_until: None,
            source: QuotaResetSource::TrustedStatus,
        };
    }
    match status {
        OpencodeStatusKind::Unavailable => failure,
        OpencodeStatusKind::NoWindows => Failure::Quota {
            reset_until: None,
            source: QuotaResetSource::TrustedStatus,
        },
        OpencodeStatusKind::Meters => {
            if active_until.is_some_and(|until| until <= now) {
                return Failure::Quota {
                    reset_until: None,
                    source: QuotaResetSource::TrustedStatus,
                };
            }
            if matches!(failure, Failure::Rate { .. } | Failure::Quota { .. }) {
                short_failure
            } else {
                failure
            }
        }
    }
}

#[cfg(test)]
mod tests;
