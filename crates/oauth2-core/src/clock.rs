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
        assert_eq!(advance(60), 60);
        assert_eq!(now_timestamp() >= Utc::now().timestamp() + 59, true);
        reset();
        assert_eq!(offset_seconds(), 0);
    }
}
