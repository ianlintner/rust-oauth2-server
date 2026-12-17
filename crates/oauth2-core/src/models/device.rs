use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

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
    #[serde(default)]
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
        let now = Utc::now();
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
        Utc::now() > self.expires_at
    }

    /// RFC 8628 §3.5: a poll is too fast when the previous poll happened
    /// less than the current (possibly escalated) interval ago.
    pub fn is_polling_too_fast(&self, now: DateTime<Utc>) -> bool {
        self.last_polled_at
            .map(|last| now < last + Duration::seconds(i64::from(self.interval_seconds)))
            .unwrap_or(false)
    }

    /// RFC 8628 §3.5: each too-fast poll increases the interval by 5 seconds.
    pub fn slow_down_interval(&self) -> i32 {
        self.interval_seconds + 5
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
