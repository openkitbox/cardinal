//! Routing trace: records the full decision context of each dispatch —
//! which candidates were available, which were skipped and why, and which
//! was selected. Stored in a ring buffer for the admin API and GUI.
//!
//! A route yields ONE CANDIDATE PER ENTRY (one account × one model), so a
//! trace row is that entry: the same account shows up once per model it serves.
//! `relay::order_ready` has already applied the route's strategy to the list by
//! the time it is traced (the direct `provider/model` path is always ranked by
//! quota — plan D5), and `smart_reason` is the verdict computed there.

use std::collections::VecDeque;
use std::sync::Mutex;

pub use cardinal_api::trace::{CandidateTrace, DispatchTrace, SkipReason};

/// Ring buffer for recent traces. Capacity is fixed; oldest entries are evicted.
pub struct TraceRing {
    inner: Mutex<VecDeque<DispatchTrace>>,
}

impl TraceRing {
    pub const CAPACITY: usize = 128;

    pub fn new() -> Self {
        Self {
            inner: Mutex::new(VecDeque::with_capacity(Self::CAPACITY)),
        }
    }

    pub fn push(&self, trace: DispatchTrace) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.len() >= Self::CAPACITY {
            inner.pop_front();
        }
        inner.push_back(trace);
    }

    /// List all traces, newest first.
    pub fn list(&self) -> Vec<DispatchTrace> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.iter().rev().cloned().collect()
    }

    /// Get a trace by request_id.
    pub fn get(&self, request_id: &str) -> Option<DispatchTrace> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.iter().find(|t| t.request_id == request_id).cloned()
    }
}

impl Default for TraceRing {
    fn default() -> Self {
        Self::new()
    }
}
