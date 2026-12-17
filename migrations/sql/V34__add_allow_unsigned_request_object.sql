-- D4 (decision): reject unsigned (alg=none) request objects by default.
-- Per-client opt-in flag. Defaults to false (unsigned JARs rejected) so
-- existing clients are unaffected; operators opt in via registration.
ALTER TABLE clients ADD COLUMN allow_unsigned_request_object BOOLEAN NOT NULL DEFAULT FALSE;
