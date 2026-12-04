// In-memory ZCode login sessions.
//
// A session holds the vendor flow handle and, once ready, the login material
// waiting to be committed. Tokens are never projected onto the status DTO.
// Every terminal transition compares a generation counter: cancelling a login
// invalidates a poller that is already in flight, so a late ready answer cannot
// create a key.

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::MutexGuard;
use std::sync::OnceLock;
use std::sync::PoisonError;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use dashmap::DashMap;
use jiff::Timestamp;
use uuid::Uuid;

use cardinal_api::admin::ZcodeLoginStatus;
use cardinal_api::admin::ZcodeTeamCandidate;
use cardinal_api::admin::ZcodeTeamSelection;

use crate::zcode::Plan;
use crate::zcode::auth::LoginInit;
use crate::zcode::auth::ReadyLogin;

const TERMINAL_RETENTION_SECS: i64 = 600;

/// Lifecycle of one ZCode login. `Ready` means the vendor answered but the key
/// has not been written; `NeedsSelection` means a team account still owes an
/// organization/project choice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionState {
    Pending,
    Ready,
    NeedsSelection,
    Succeeded { key_id: i64 },
    Failed { message: String },
    Expired,
    Cancelled,
}

impl SessionState {
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        !matches!(self, Self::Pending | Self::Ready | Self::NeedsSelection)
    }

    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Ready => "ready",
            Self::NeedsSelection => "needs_selection",
            Self::Succeeded { .. } => "succeeded",
            Self::Failed { .. } => "failed",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
        }
    }
}

/// One login's mutable half, guarded by a single lock so multi-field
/// transitions cannot interleave.
struct Inner {
    state: SessionState,
    finished_at: Option<Timestamp>,
    ready: Option<Box<ReadyLogin>>,
    candidates: Vec<ZcodeTeamCandidate>,
    selection: Option<ZcodeTeamSelection>,
}

/// One session's public handle, shared by the registry and its poller.
pub struct Session {
    flow_id: String,
    poll_token: String,
    authorize_url: String,
    expires_at: Timestamp,
    poll_interval_sec: u64,
    generation: AtomicU64,
    inner: Mutex<Inner>,
}

impl Session {
    pub fn new(init: LoginInit) -> Self {
        Self {
            flow_id: init.flow_id,
            poll_token: init.poll_token,
            authorize_url: init.authorize_url,
            expires_at: init.expires_at,
            poll_interval_sec: init.poll_interval_sec,
            generation: AtomicU64::new(0),
            inner: Mutex::new(Inner {
                state: SessionState::Pending,
                finished_at: None,
                ready: None,
                candidates: Vec::new(),
                selection: None,
            }),
        }
    }

    #[must_use]
    pub fn flow_id(&self) -> &str {
        &self.flow_id
    }

    #[must_use]
    pub fn authorize_url(&self) -> &str {
        &self.authorize_url
    }

    #[must_use]
    pub fn poll_token(&self) -> &str {
        &self.poll_token
    }

    #[must_use]
    pub fn expires_at(&self) -> Timestamp {
        self.expires_at
    }

    #[must_use]
    pub fn poll_interval_sec(&self) -> u64 {
        self.poll_interval_sec
    }

    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn state(&self) -> SessionState {
        self.lock().state.clone()
    }

    /// The team choice supplied by the operator, when there is one.
    #[must_use]
    pub fn selection(&self) -> Option<ZcodeTeamSelection> {
        self.lock().selection.clone()
    }

    /// A team choice supplied when the login was started: no second selection
    /// step is needed once the vendor answers ready.
    pub fn preset_selection(&self, selection: ZcodeTeamSelection) {
        let mut inner = self.lock();
        if inner.state == SessionState::Pending {
            inner.selection = Some(selection);
        }
    }

    /// Render the caller-visible status. No token, poll token or vendor detail
    /// is included; only the non-secret team candidates are.
    #[must_use]
    pub fn status(&self, session: Uuid, now: Timestamp) -> ZcodeLoginStatus {
        let inner = self.lock();
        let message = match &inner.state {
            SessionState::Failed { message } => Some(message.clone()),
            _ => None,
        };
        let visible = !inner.state.is_terminal();
        ZcodeLoginStatus {
            session: session.to_string(),
            state: inner.state.as_str().to_owned(),
            message,
            authorize_url: visible.then(|| self.authorize_url.clone()),
            flow_id: visible.then(|| self.flow_id.clone()),
            expires_in: (self.expires_at - now).as_secs().max(0),
            poll_interval_sec: self.poll_interval_sec,
            candidates: matches!(inner.state, SessionState::NeedsSelection)
                .then(|| inner.candidates.clone()),
            key_id: match inner.state {
                SessionState::Succeeded { key_id } => Some(key_id),
                _ => None,
            },
        }
    }

    /// Store one ready answer. A second ready answer, a cancelled session and
    /// a poller from an older generation are all rejected.
    pub fn set_ready(
        &self,
        ready: ReadyLogin,
        candidates: Vec<ZcodeTeamCandidate>,
        plan: Plan,
        generation: u64,
    ) -> bool {
        let mut inner = self.lock();
        if generation != self.generation() || inner.state != SessionState::Pending {
            return false;
        }
        inner.state = if plan == Plan::Team && inner.selection.is_none() {
            SessionState::NeedsSelection
        } else {
            SessionState::Ready
        };
        inner.candidates = candidates;
        inner.ready = Some(Box::new(ready));
        true
    }

    /// Accept the operator's team choice while the session is waiting for it.
    pub fn select(&self, selection: ZcodeTeamSelection, generation: u64) -> bool {
        let mut inner = self.lock();
        if generation != self.generation() || inner.state != SessionState::NeedsSelection {
            return false;
        }
        inner.selection = Some(selection);
        inner.state = SessionState::Ready;
        true
    }

    /// Take the ready material exactly once. A cancel between ready and commit
    /// bumps the generation, so the poller's stale take yields nothing.
    pub fn take_ready(&self, generation: u64) -> Option<Box<ReadyLogin>> {
        let mut inner = self.lock();
        if generation != self.generation()
            || inner.state.is_terminal()
            || inner.state == SessionState::Pending
            || inner.state == SessionState::NeedsSelection
        {
            return None;
        }
        inner.ready.take()
    }

    /// CAS a terminal verdict. Only the first terminal write wins.
    pub fn finish(&self, next: SessionState, generation: u64, now: Timestamp) -> bool {
        if !next.is_terminal() || generation != self.generation() {
            return false;
        }
        let mut inner = self.lock();
        if inner.state.is_terminal() {
            return false;
        }
        inner.state = next;
        inner.finished_at = Some(now);
        true
    }

    /// Cancellation invalidates the poller first, then writes the verdict.
    pub fn cancel(&self, now: Timestamp) -> bool {
        self.generation.fetch_add(1, Ordering::SeqCst);
        let generation = self.generation();
        self.finish(SessionState::Cancelled, generation, now)
    }

    pub fn fail(&self, message: String, generation: u64, now: Timestamp) -> bool {
        self.finish(SessionState::Failed { message }, generation, now)
    }

    pub fn expire(&self, now: Timestamp) -> bool {
        let generation = self.generation();
        self.finish(SessionState::Expired, generation, now)
    }

    fn is_stale(&self, now: Timestamp) -> bool {
        self.lock()
            .finished_at
            .is_some_and(|at| now.duration_since(at).as_secs() > TERMINAL_RETENTION_SECS)
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::warn!("ZCode login session lock was poisoned; recovering");
                PoisonError::into_inner(poisoned)
            }
        }
    }
}

/// Process-local registry. The clone shares the same map, so tests can use a
/// private instance while the admin surface uses [`shared`].
#[derive(Clone, Default)]
pub struct ZcodeLogins {
    sessions: Arc<DashMap<Uuid, Arc<Session>>>,
}

static SHARED: OnceLock<ZcodeLogins> = OnceLock::new();

#[must_use]
pub fn shared() -> &'static ZcodeLogins {
    SHARED.get_or_init(ZcodeLogins::new)
}

impl ZcodeLogins {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a waiting login and hand its poller the shared session handle.
    pub fn start(&self, init: LoginInit, now: Timestamp) -> (Uuid, Arc<Session>) {
        self.expire(now);
        let id = Uuid::new_v4();
        let session = Arc::new(Session::new(init));
        self.sessions.insert(id, Arc::clone(&session));
        (id, session)
    }

    #[must_use]
    pub fn get(&self, id: &Uuid, now: Timestamp) -> Option<Arc<Session>> {
        self.expire(now);
        self.sessions.get(id).map(|entry| Arc::clone(entry.value()))
    }

    #[must_use]
    pub fn status(&self, id: &Uuid, now: Timestamp) -> Option<ZcodeLoginStatus> {
        self.get(id, now).map(|session| session.status(*id, now))
    }

    pub fn fail(&self, id: &Uuid, message: String, generation: u64, now: Timestamp) -> bool {
        self.get(id, now).is_some_and(|session| {
            session.finish(SessionState::Failed { message }, generation, now)
        })
    }

    pub fn succeed(&self, id: &Uuid, key_id: i64, generation: u64, now: Timestamp) -> bool {
        self.get(id, now).is_some_and(|session| {
            session.finish(SessionState::Succeeded { key_id }, generation, now)
        })
    }

    pub fn cancel(&self, id: &Uuid, now: Timestamp) -> bool {
        self.get(id, now).is_some_and(|session| session.cancel(now))
    }

    /// Expire waiting sessions and prune terminal ones after ten minutes.
    /// Collection precedes removal to avoid DashMap shard deadlocks.
    pub fn expire(&self, now: Timestamp) {
        let mut waiting = Vec::new();
        let mut stale = Vec::new();
        for entry in self.sessions.iter() {
            let session = entry.value();
            if !session.state().is_terminal() && now >= session.expires_at() {
                waiting.push(Arc::clone(session));
            } else if session.is_stale(now) {
                stale.push(*entry.key());
            }
        }
        for session in waiting {
            session.expire(now);
        }
        for id in stale {
            self.sessions.remove(&id);
        }
    }
}
