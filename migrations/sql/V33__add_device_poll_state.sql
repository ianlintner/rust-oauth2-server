-- RFC 8628 §3.5: per-device-code poll tracking and interval escalation.
ALTER TABLE device_authorizations ADD COLUMN IF NOT EXISTS last_polled_at TIMESTAMPTZ;
