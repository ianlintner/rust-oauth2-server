//! Process-local test clock (conformance `test-clock` capability).
//!
//! Mirrors `src/oauth2_server/clock.py`: a single `AtomicI64` offset in
//! seconds (default `0`) added to the real system time. The offset is
//! process-local and resets on restart. Time-dependent decisions that the
//! conformance suite exercises use [`now`] / [`now_timestamp`] so a
//! `POST /conformance/clock` advance is visible to them.
use chrono::{DateTime, Utc};
use std::sync::atomic::{AtomicI64, Ordering};

static OFFSET_SECS: AtomicI64 = AtomicI64::new(0);

/// Current time: real `Utc::now()` plus the configured test-clock offset.
pub fn now() -> DateTime<Utc> {
    Utc::now() + chrono::Duration::seconds(offset_seconds())
}

/// Current Unix timestamp in seconds, honouring the test-clock offset.
pub fn now_timestamp() -> i64 {
    now().timestamp()
}

/// Monotonic time for process-local TTLs. Never derive elapsed time from
/// UTC: an NTP correction must not age out replay entries or extend PAR.
/// Only explicit test advances move this clock ahead of `Instant`.
pub fn monotonic_now() -> std::time::Instant {
    std::time::Instant::now() + std::time::Duration::from_secs(offset_seconds().max(0) as u64)
}

/// Advance the clock by `seconds` and return the new offset.
pub fn advance(seconds: i64) -> i64 {
    OFFSET_SECS.fetch_add(seconds, Ordering::SeqCst) + seconds
}

/// Current offset in seconds.
pub fn offset_seconds() -> i64 {
    OFFSET_SECS.load(Ordering::SeqCst)
}

/// Reset the offset to zero.
pub fn reset() {
    OFFSET_SECS.store(0, Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn advance_and_reset_round_trip() {
        reset();
        assert_eq!(offset_seconds(), 0);
        let start = monotonic_now();
        assert_eq!(advance(60), 60);
        assert!(now_timestamp() >= Utc::now().timestamp() + 59);
        assert!(monotonic_now().duration_since(start).as_secs() >= 60);
        reset();
        assert_eq!(offset_seconds(), 0);
    }
}
