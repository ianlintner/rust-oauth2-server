//! RFC 7523 §3 / RFC 9700 §2.5 — JWT client-assertion replay prevention.
//!
//! A JWT bearer assertion carries a unique `jti`; the AS MUST reject any
//! assertion whose `(iss, jti)` pair has already been seen within the
//! assertion's validity window. Without this check, an attacker who
//! captures one valid assertion can replay it indefinitely (up to `exp`)
//! from their own origin, since the server otherwise accepts any assertion
//! that decodes and passes signature verification.
//!
//! This guard is an in-process LRU-bounded map of `(client_id, jti)` →
//! expiry. It is intentionally simple — a single `Mutex<HashMap>` because
//! the cache is only touched by client-assertion validations, which run
//! at most once per token request. Entries are pruned opportunistically
//! on insert; a hard size cap bounds memory even under abuse.
//!
//! For multi-node deployments the caller can swap in a Redis-backed
//! implementation of [`JtiReplayStore`] when the `redis-cache` feature
//! is enabled (out of scope for this initial commit — the in-memory
//! guard is sufficient for single-node deployments and for stopping the
//! attack in the "attacker hits the same replica" case, which is the
//! common one behind a sticky-session load balancer).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Result of observing a `(client_id, jti)` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObserveResult {
    /// First time we have seen this pair within its validity window.
    Fresh,
    /// The pair has already been observed — reject the assertion as a replay.
    Replay,
    /// The guard is full. The assertion must be rejected: evicting an
    /// existing id would re-open replay for that still-valid assertion.
    CapacityExhausted,
}

/// Default hard cap on in-memory entries. When full, new assertions are
/// rejected rather than evicting still-valid ids (which would re-open replay).
const DEFAULT_MAX_ENTRIES: usize = 100_000;

/// Maximum accepted lifetime of a client assertion (RFC 7523 §3 item 4).
/// Replay state is retained for this whole window, so an assertion cannot be
/// replayed after the guard forgets its `jti`.
pub const MAX_ASSERTION_LIFETIME_SECS: u64 = 300;

#[derive(Debug)]
pub struct JtiReplayGuard {
    inner: Mutex<Inner>,
    max_entries: usize,
}

#[derive(Debug)]
struct Inner {
    seen: HashMap<String, Instant>,
}

impl Default for JtiReplayGuard {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_MAX_ENTRIES)
    }
}

impl JtiReplayGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            inner: Mutex::new(Inner {
                seen: HashMap::new(),
            }),
            max_entries: max_entries.max(1),
        }
    }

    /// Test-only: simulate a process restart by forgetting all ids.
    #[doc(hidden)]
    pub fn clear(&self) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .seen
            .clear();
    }

    /// Record `(client_id, jti)` with the assertion's remaining validity.
    ///
    /// Returns [`ObserveResult::Replay`] when the pair was already seen and
    /// its previous entry has not yet expired.
    pub fn observe(&self, client_id: &str, jti: &str, ttl: Duration) -> ObserveResult {
        let now = Instant::now();
        let expires_at = now + ttl;
        let key = format!("{client_id}\0{jti}");

        let mut inner = self.inner.lock().expect("jti replay mutex poisoned");

        // Opportunistic cleanup — drop any expired entries we trip over
        // instead of scanning on every observe. Under steady-state load
        // the map stays close to the size of the active assertion window.
        inner.seen.retain(|_, exp| *exp > now);

        if let Some(existing) = inner.seen.get(&key) {
            if *existing > now {
                return ObserveResult::Replay;
            }
        }

        // Hard cap — reject the new assertion rather than forgetting a
        // still-valid id: eviction would re-open replay for that assertion.
        if inner.seen.len() >= self.max_entries {
            return ObserveResult::CapacityExhausted;
        }

        inner.seen.insert(key, expires_at);
        ObserveResult::Fresh
    }

    /// Current entry count — exposed for test assertions only.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().seen.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_observation_is_fresh_replay_rejected() {
        let guard = JtiReplayGuard::new();
        let ttl = Duration::from_secs(60);
        assert_eq!(guard.observe("c1", "jti-a", ttl), ObserveResult::Fresh);
        assert_eq!(guard.observe("c1", "jti-a", ttl), ObserveResult::Replay);
    }

    #[test]
    fn different_clients_do_not_collide_on_same_jti() {
        let guard = JtiReplayGuard::new();
        let ttl = Duration::from_secs(60);
        assert_eq!(guard.observe("c1", "jti-x", ttl), ObserveResult::Fresh);
        // Same jti, different client_id — treated as a separate assertion.
        assert_eq!(guard.observe("c2", "jti-x", ttl), ObserveResult::Fresh);
    }

    #[test]
    fn expired_entry_is_treated_as_fresh_again() {
        let guard = JtiReplayGuard::new();
        // Zero-TTL entry expires at the instant it's inserted; the next
        // observe past the retain() sweep sees an empty slot.
        assert_eq!(
            guard.observe("c1", "jti-zero", Duration::from_nanos(1)),
            ObserveResult::Fresh
        );
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(
            guard.observe("c1", "jti-zero", Duration::from_secs(60)),
            ObserveResult::Fresh
        );
    }

    #[test]
    fn entry_is_retained_for_full_ttl() {
        // The lifetime bound is enforced by the caller; the guard keeps the
        // id for the entire TTL it is given (no silent five-minute clamp).
        let guard = JtiReplayGuard::with_capacity(4);
        assert_eq!(
            guard.observe("c", "j", Duration::from_secs(3)),
            ObserveResult::Fresh
        );
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(
            guard.observe("c", "j", Duration::from_secs(3)),
            ObserveResult::Replay
        );
    }

    #[test]
    fn jti_guard_full_rejects_new_instead_of_forgetting_old() {
        let guard = JtiReplayGuard::with_capacity(4);
        for i in 0..4 {
            assert_eq!(
                guard.observe("c", &format!("j-{i}"), Duration::from_secs(60)),
                ObserveResult::Fresh
            );
        }
        assert_eq!(guard.len(), 4);
        // A full guard must not evict a still-valid id to make room.
        assert_eq!(
            guard.observe("c", "j-4", Duration::from_secs(60)),
            ObserveResult::CapacityExhausted
        );
        assert_eq!(guard.len(), 4);
        // The original assertion is still remembered, so its replay is caught.
        assert_eq!(
            guard.observe("c", "j-0", Duration::from_secs(60)),
            ObserveResult::Replay
        );
    }
}
