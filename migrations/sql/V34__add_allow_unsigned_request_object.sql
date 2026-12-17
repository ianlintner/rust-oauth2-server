-- D4 (decision): reject unsigned (alg=none) request objects by default.
-- Existing and new public clients require explicit operator opt-in in storage;
-- client registration cannot enable unsigned JARs.
ALTER TABLE clients ADD COLUMN allow_unsigned_request_object BOOLEAN NOT NULL DEFAULT FALSE;
