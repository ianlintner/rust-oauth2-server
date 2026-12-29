use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Upper bound for the RFC 8628 §3.5 per-code polling interval after repeated
/// `slow_down` escalations. Kept well below the device-code lifetime (600 s)
/// so a fast-polling client cannot inflate the interval unboundedly.
pub const MAX_DEVICE_POLL_INTERVAL_SECONDS: i32 = 120;

#[cfg_attr(feature = "sqlx", derive(sqlx::FromRow))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceAuthorization {
    pub id: String,
    pub device_code: String,
    pub user_code: String,
    pub client_id: String,
    pub scope: String,
    #[serde(deserialize_with = "crate::chrono_serde::deserialize")]
    pub created_at: DateTime<Utc>,
    #[serde(deserialize_with = "crate::chrono_serde::deserialize")]
    pub expires_at: DateTime<Utc>,
    pub interval_seconds: i32,
    /// Last time the token endpoint was polled with this device code
    /// (RFC 8628 §3.5). `None` until the first poll.
    ///
    /// Tolerate every BSON shape (RFC 3339 string, BSON Date, extended JSON)
    /// the way the sibling `created_at`/`expires_at` fields do, so a mixed
    /// Mongo write history cannot fail deserialization.
    #[serde(default, deserialize_with = "crate::chrono_serde::deserialize_opt")]
    pub last_polled_at: Option<DateTime<Utc>>,
    pub approved: bool,
    pub denied: bool,
    pub used: bool,
    pub user_id: Option<String>,
}

impl DeviceAuthorization {
    /// Copy with the device code replaced by its at-rest verifier
    /// (idempotent). The short `user_code` is typed by a human and stays as-is.
    pub fn for_storage(&self) -> Self {
        let mut d = self.clone();
        d.device_code = crate::at_rest::protect_bearer(&d.device_code);
        d
    }

    pub fn new(
        device_code: String,
        user_code: String,
        client_id: String,
        scope: String,
        expires_in_seconds: i64,
        interval_seconds: i32,
    ) -> Self {
        let now = crate::clock::now();
        Self {
            id: Uuid::new_v4().to_string(),
            device_code,
            user_code,
            client_id,
            scope,
            created_at: now,
            expires_at: now + Duration::seconds(expires_in_seconds),
            interval_seconds,
            last_polled_at: None,
            approved: false,
            denied: false,
            used: false,
            user_id: None,
        }
    }

    pub fn is_expired(&self) -> bool {
        crate::clock::now() > self.expires_at
    }

    /// RFC 8628 §3.5: a poll is too fast when the previous poll happened
    /// less than the current (possibly escalated) interval ago.
    pub fn is_polling_too_fast(&self, now: DateTime<Utc>) -> bool {
        self.last_polled_at
            .map(|last| now < last + Duration::seconds(i64::from(self.interval_seconds)))
            .unwrap_or(false)
    }

    /// RFC 8628 §3.5: each too-fast poll increases the interval by 5 seconds,
    /// capped so a client that keeps polling fast cannot inflate the interval
    /// unboundedly for the lifetime of the device code.
    pub fn slow_down_interval(&self) -> i32 {
        (self.interval_seconds + 5).min(MAX_DEVICE_POLL_INTERVAL_SECONDS)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DeviceAuthorizationResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: i64,
    pub interval: i32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slow_down_interval_escalates_by_five() {
        let d = DeviceAuthorization::new(
            "device".into(),
            "USER-CODE".into(),
            "client".into(),
            "read".into(),
            600,
            5,
        );
        assert_eq!(d.slow_down_interval(), 10);
        assert_eq!(d.slow_down_interval(), 10); // derived from stored interval, not cumulative
    }

    #[test]
    fn slow_down_interval_is_capped() {
        let mut d = DeviceAuthorization::new(
            "device".into(),
            "USER-CODE".into(),
            "client".into(),
            "read".into(),
            600,
            MAX_DEVICE_POLL_INTERVAL_SECONDS - 2,
        );
        assert_eq!(d.slow_down_interval(), MAX_DEVICE_POLL_INTERVAL_SECONDS);
        d.interval_seconds = MAX_DEVICE_POLL_INTERVAL_SECONDS;
        assert_eq!(d.slow_down_interval(), MAX_DEVICE_POLL_INTERVAL_SECONDS);
    }
}
