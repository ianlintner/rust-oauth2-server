//! Forward-only SQLite baseline. Keep this DDL immutable once deployed.
use sqlx::{Executor, SqlitePool};

const NAME: &str = "0001_v2_baseline";
const BASELINE_DDL_CANONICAL: &[u8] = BASELINE_DDL.as_bytes();
const TABLES: &[&str] = &[
    "clients",
    "denylist",
    "audit_log",
    "users",
    "tokens",
    "authorization_codes",
    "device_authorizations",
    "resources",
    "transaction_authorizations",
    "trusted_issuers",
    "dpop_jtis",
];

const BASELINE_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS clients (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL UNIQUE,
    client_secret TEXT NOT NULL,
    redirect_uris TEXT NOT NULL,
    grant_types TEXT NOT NULL,
    scope TEXT NOT NULL,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    token_endpoint_auth_method TEXT NOT NULL DEFAULT 'client_secret_basic',
    registration_access_token TEXT NOT NULL DEFAULT '',
    response_types TEXT NOT NULL DEFAULT '["code"]',
    contacts TEXT NOT NULL DEFAULT '',
    logo_uri TEXT NOT NULL DEFAULT '',
    client_uri TEXT NOT NULL DEFAULT '',
    policy_uri TEXT NOT NULL DEFAULT '',
    tos_uri TEXT NOT NULL DEFAULT '',
    jwks TEXT NOT NULL DEFAULT '',
    jwks_uri TEXT NOT NULL DEFAULT '',
    backchannel_logout_uri TEXT NOT NULL DEFAULT '',
    backchannel_logout_session_required INTEGER NOT NULL DEFAULT 0,
    frontchannel_logout_uri TEXT NOT NULL DEFAULT '',
    frontchannel_logout_session_required INTEGER NOT NULL DEFAULT 0,
    post_logout_redirect_uris TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    require_state INTEGER NOT NULL DEFAULT 0,
    tls_client_certificate_subject_dn TEXT NOT NULL DEFAULT '',
    dpop_nonce_required INTEGER NOT NULL DEFAULT 0,
    allowed_actors TEXT NOT NULL DEFAULT '[]',
    tls_client_auth_san TEXT NOT NULL DEFAULT '',
    software_id TEXT NOT NULL DEFAULT '',
    software_version TEXT NOT NULL DEFAULT '',
    cimd_managed BOOLEAN NOT NULL DEFAULT FALSE,
    allow_unsigned_request_object BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS idx_clients_client_id ON clients(client_id);
CREATE TABLE IF NOT EXISTS denylist (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    expires_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_denylist_kind_value ON denylist(kind, value);
CREATE INDEX IF NOT EXISTS idx_denylist_kind ON denylist(kind);
CREATE TABLE IF NOT EXISTS audit_log (
    id TEXT PRIMARY KEY,
    actor_id TEXT NOT NULL DEFAULT '',
    actor_email TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    target_kind TEXT NOT NULL DEFAULT '',
    target_id TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    metadata TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_log_actor_id ON audit_log(actor_id);
CREATE INDEX IF NOT EXISTS idx_audit_log_action ON audit_log(action);
CREATE INDEX IF NOT EXISTS idx_audit_log_target ON audit_log(target_kind, target_id);
CREATE INDEX IF NOT EXISTS idx_audit_log_created_at ON audit_log(created_at);
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    email TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    role TEXT NOT NULL DEFAULT 'user',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE TABLE IF NOT EXISTS tokens (
    id TEXT PRIMARY KEY,
    access_token TEXT NOT NULL UNIQUE,
    refresh_token TEXT,
    token_type TEXT NOT NULL,
    expires_in INTEGER NOT NULL,
    scope TEXT NOT NULL,
    client_id TEXT NOT NULL,
    user_id TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    token_family TEXT,
    act TEXT,
    cnf TEXT,
    resource TEXT,
    FOREIGN KEY (client_id) REFERENCES clients(client_id),
    FOREIGN KEY (user_id) REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_tokens_access_token ON tokens(access_token);
CREATE INDEX IF NOT EXISTS idx_tokens_refresh_token ON tokens(refresh_token);
CREATE INDEX IF NOT EXISTS idx_tokens_client_id ON tokens(client_id);
CREATE INDEX IF NOT EXISTS idx_tokens_user_id ON tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_tokens_token_family ON tokens(token_family);
CREATE TABLE IF NOT EXISTS authorization_codes (
    id TEXT PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    client_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    scope TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    code_challenge TEXT,
    code_challenge_method TEXT,
    nonce TEXT,
    resource TEXT,
    authorization_details TEXT,
    claims_request TEXT,
    token_family TEXT,
    dpop_jkt TEXT,
    requested_actor TEXT,
    FOREIGN KEY (client_id) REFERENCES clients(client_id),
    FOREIGN KEY (user_id) REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_authorization_codes_code ON authorization_codes(code);
CREATE INDEX IF NOT EXISTS idx_authorization_codes_client_id ON authorization_codes(client_id);
CREATE INDEX IF NOT EXISTS idx_authorization_codes_user_id ON authorization_codes(user_id);
CREATE TABLE IF NOT EXISTS device_authorizations (
    id TEXT PRIMARY KEY,
    device_code TEXT NOT NULL UNIQUE,
    user_code TEXT NOT NULL UNIQUE,
    client_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    interval_seconds INTEGER NOT NULL,
    last_polled_at TEXT,
    approved INTEGER NOT NULL DEFAULT 0,
    denied INTEGER NOT NULL DEFAULT 0,
    used INTEGER NOT NULL DEFAULT 0,
    user_id TEXT,
    FOREIGN KEY (client_id) REFERENCES clients(client_id),
    FOREIGN KEY (user_id) REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_device_authorizations_device_code ON device_authorizations(device_code);
CREATE INDEX IF NOT EXISTS idx_device_authorizations_user_code ON device_authorizations(user_code);
CREATE INDEX IF NOT EXISTS idx_device_authorizations_client_id ON device_authorizations(client_id);
CREATE TABLE IF NOT EXISTS resources (
    id TEXT PRIMARY KEY,
    resource_uri TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    scopes TEXT NOT NULL DEFAULT '[]',
    authorization_details_types TEXT NOT NULL DEFAULT '[]',
    txn_challenge_jwks_uri TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_resources_resource_uri ON resources(resource_uri);
CREATE TABLE IF NOT EXISTS transaction_authorizations (
    id TEXT PRIMARY KEY,
    transaction_authorization_id TEXT NOT NULL UNIQUE,
    client_id TEXT NOT NULL,
    user_id TEXT,
    resource_uri TEXT NOT NULL,
    txn TEXT NOT NULL,
    authorization_details TEXT NOT NULL DEFAULT '[]',
    reason TEXT NOT NULL DEFAULT '',
    reason_uri TEXT NOT NULL DEFAULT '',
    act TEXT,
    acr_values TEXT NOT NULL DEFAULT '',
    max_age INTEGER,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    interval_seconds INTEGER NOT NULL DEFAULT 5,
    approved INTEGER NOT NULL DEFAULT 0,
    denied INTEGER NOT NULL DEFAULT 0,
    used INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_transaction_authorizations_txn_auth_id ON transaction_authorizations(transaction_authorization_id);
CREATE INDEX IF NOT EXISTS idx_transaction_authorizations_client_id ON transaction_authorizations(client_id);
CREATE TABLE IF NOT EXISTS trusted_issuers (
    id TEXT PRIMARY KEY,
    issuer TEXT NOT NULL UNIQUE,
    jwks_uri TEXT NOT NULL,
    allowed_audiences TEXT NOT NULL DEFAULT '[]',
    subject_mapping TEXT NOT NULL DEFAULT 'sub',
    jit_provision INTEGER NOT NULL DEFAULT 0,
    allowed_client_ids TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_trusted_issuers_issuer ON trusted_issuers(issuer);
CREATE TABLE IF NOT EXISTS dpop_jtis (
    jti TEXT PRIMARY KEY,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dpop_jtis_expires_at ON dpop_jtis(expires_at);
"#;

const UPGRADES: &[(&str, &str, &str)] = &[
    ("clients", "enabled", "INTEGER NOT NULL DEFAULT 1"),
    (
        "clients",
        "tls_client_certificate_subject_dn",
        "TEXT NOT NULL DEFAULT ''",
    ),
    (
        "clients",
        "dpop_nonce_required",
        "INTEGER NOT NULL DEFAULT 0",
    ),
    ("clients", "allowed_actors", "TEXT NOT NULL DEFAULT '[]'"),
    ("clients", "tls_client_auth_san", "TEXT NOT NULL DEFAULT ''"),
    ("clients", "software_id", "TEXT NOT NULL DEFAULT ''"),
    ("clients", "software_version", "TEXT NOT NULL DEFAULT ''"),
    ("clients", "cimd_managed", "BOOLEAN NOT NULL DEFAULT FALSE"),
    (
        "clients",
        "allow_unsigned_request_object",
        "BOOLEAN NOT NULL DEFAULT FALSE",
    ),
    ("tokens", "act", "TEXT"),
    ("tokens", "cnf", "TEXT"),
    ("tokens", "resource", "TEXT"),
    ("device_authorizations", "last_polled_at", "TEXT"),
    (
        "transaction_authorizations",
        "acr_values",
        "TEXT NOT NULL DEFAULT ''",
    ),
    ("transaction_authorizations", "max_age", "INTEGER"),
    ("authorization_codes", "authorization_details", "TEXT"),
    ("authorization_codes", "claims_request", "TEXT"),
    ("authorization_codes", "token_family", "TEXT"),
    ("authorization_codes", "dpop_jkt", "TEXT"),
    ("authorization_codes", "requested_actor", "TEXT"),
];

/// SQLite schema version 2: `authorization_codes.sid` (OIDC Back-Channel
/// Logout sid) and `authorization_codes.auth_time` (OIDC Core `auth_time`).
/// Mirrors Postgres `V35__add_auth_time_and_sid_to_auth_codes.sql`.
const V2_VERSION: i64 = 2;
const V2_NAME: &str = "0002_auth_code_sid_and_auth_time";
const V2_COLUMNS: &[(&str, &str, &str)] = &[
    ("authorization_codes", "sid", "TEXT"),
    ("authorization_codes", "auth_time", "INTEGER"),
];
const V2_CANONICAL: &[u8] = b"ALTER TABLE authorization_codes ADD COLUMN sid TEXT; ALTER TABLE authorization_codes ADD COLUMN auth_time INTEGER;";

/// Add one column if `pragma_table_info` does not already list it.
async fn add_col(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    (t, c, d): (&str, &str, &str),
) -> Result<(), sqlx::Error> {
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pragma_table_info(?) WHERE name=?)")
            .bind(t)
            .bind(c)
            .fetch_one(&mut **tx)
            .await?;
    if !exists {
        sqlx::query(&format!("ALTER TABLE {t} ADD COLUMN {c} {d}"))
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

/// Serialize inspection and migration on one connection; dropping the transaction rolls back.
pub async fn apply_sqlite_migrations(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let checksum = oauth2_core::at_rest::sha256_hex(BASELINE_DDL_CANONICAL);
    let v2_checksum = oauth2_core::at_rest::sha256_hex(V2_CANONICAL);
    tx.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY,
                name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at TEXT NOT NULL)",
    )
    .await?;
    let rows = sqlx::query_as::<_, (i64, String, String)>(
        "SELECT version, name, checksum FROM schema_migrations ORDER BY version",
    )
    .fetch_all(&mut *tx)
    .await?;
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT GLOB 'sqlite_*'
         AND name != 'schema_migrations'",
    )
    .fetch_all(&mut *tx)
    .await?;
    if rows.is_empty() {
        for table in tables {
            if !TABLES.contains(&table.as_str()) {
                return Err(sqlx::Error::Protocol(format!(
                    "Unknown unversioned SQLite table: {table}"
                )));
            }
        }
        tx.execute(BASELINE_DDL).await?;
        for upgrade in UPGRADES {
            add_col(&mut tx, *upgrade).await?;
        }
        sqlx::query("INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (1, ?, ?, ?)")
        .bind(NAME)
        .bind(&checksum)
        .bind(chrono::Utc::now().to_rfc3339())
        .execute(&mut *tx)
        .await?;
    } else {
        // Accept only (1, NAME, v1_checksum) alone (v1 awaiting upgrade) or
        // that row plus (2, V2_NAME, v2_checksum).
        let v2_applied = rows
            .iter()
            .any(|(v, n, c)| *v == V2_VERSION && n == V2_NAME && *c == v2_checksum);
        let expect: Vec<(i64, &str, &str)> = if v2_applied {
            vec![(1, NAME, &checksum), (V2_VERSION, V2_NAME, &v2_checksum)]
        } else {
            vec![(1, NAME, &checksum)]
        };
        let valid = rows.len() == expect.len()
            && expect
                .iter()
                .zip(&rows)
                .all(|((v, n, c), (rv, rn, rc))| v == rv && n == rn && *c == rc.as_str());
        if !valid {
            let version = rows.iter().map(|(v, _, _)| *v).max().unwrap_or_default();
            return Err(sqlx::Error::Protocol(format!(
                "Unsupported or changed SQLite migration: {version}"
            )));
        }
        for table in TABLES {
            if !tables.iter().any(|name| name == table) {
                return Err(sqlx::Error::Protocol(format!(
                    "Missing SQLite baseline table: {table}"
                )));
            }
        }
        if v2_applied {
            return tx.commit().await;
        }
    }
    // Fresh DB or an existing v1 DB: apply the v2 columns idempotently and
    // record v2 in the ledger.
    for column in V2_COLUMNS {
        add_col(&mut tx, *column).await?;
    }
    sqlx::query(
        "INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (?, ?, ?, ?)",
    )
    .bind(V2_VERSION)
    .bind(V2_NAME)
    .bind(&v2_checksum)
    .bind(chrono::Utc::now().to_rfc3339())
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

#[cfg(test)]
mod tests {
    use sqlx::sqlite::SqlitePoolOptions;
    use sqlx::{Executor, SqlitePool};

    use super::apply_sqlite_migrations;

    #[test]
    fn migration_checksum_uses_plain_sha256() {
        assert_eq!(
            oauth2_core::at_rest::sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    async fn database() -> SqlitePool {
        SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap()
    }

    async fn ledger(pool: &SqlitePool) -> Vec<(i64, String, String, String)> {
        sqlx::query_as("SELECT version, name, checksum, applied_at FROM schema_migrations")
            .fetch_all(pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn fresh_baseline_is_recorded_only_once() {
        let pool = database().await;
        apply_sqlite_migrations(&pool).await.unwrap();
        let rows = ledger(&pool).await;
        assert_eq!(rows.len(), 2);
        let (version, name, checksum, applied) = &rows[0];
        assert_eq!(*version, 1);
        assert_eq!(name, "0001_v2_baseline");
        assert_eq!(checksum.len(), 64);
        assert_eq!(
            chrono::DateTime::parse_from_rfc3339(applied)
                .unwrap()
                .offset()
                .local_minus_utc(),
            0
        );
        let (v2_version, v2_name, v2_checksum, _) = &rows[1];
        assert_eq!(*v2_version, 2);
        assert_eq!(v2_name, "0002_auth_code_sid_and_auth_time");
        assert_eq!(v2_checksum.len(), 64);
        apply_sqlite_migrations(&pool).await.unwrap();
        assert_eq!(rows, ledger(&pool).await);
    }

    #[tokio::test]
    async fn legacy_upgrade_preserves_rows_and_sets_defaults() {
        let pool = database().await;
        apply_sqlite_migrations(&pool).await.unwrap();
        pool.execute("DROP TABLE schema_migrations; ALTER TABLE clients DROP COLUMN enabled;
                      INSERT INTO clients(id, client_id, client_secret, redirect_uris, grant_types,
                      scope, name, created_at, updated_at) VALUES ('1','old','','[]','[]','','','','')")
            .await.unwrap();
        apply_sqlite_migrations(&pool).await.unwrap();
        let enabled: i64 = sqlx::query_scalar("SELECT enabled FROM clients WHERE client_id='old'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(enabled, 1);
        assert_eq!(ledger(&pool).await.len(), 2);
    }

    #[tokio::test]
    async fn unknown_unversioned_tables_are_not_adopted() {
        let pool = database().await;
        pool.execute("CREATE TABLE unrelated(id INTEGER)")
            .await
            .unwrap();
        assert!(apply_sqlite_migrations(&pool).await.is_err());
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM sqlite_master WHERE type='table'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn refuses_drift_downgrade_unknown_versions_and_missing_tables() {
        for change in [
            "UPDATE schema_migrations SET checksum='other'",
            "UPDATE schema_migrations SET name='other'",
            "INSERT INTO schema_migrations SELECT 3, '0003_future', checksum, applied_at FROM schema_migrations WHERE version=1",
            "UPDATE schema_migrations SET version=0 WHERE version=1",
            "DROP TABLE audit_log",
        ] {
            let pool = database().await;
            apply_sqlite_migrations(&pool).await.unwrap();
            pool.execute(change).await.unwrap();
            let before = ledger(&pool).await;
            assert!(apply_sqlite_migrations(&pool).await.is_err(), "{change}");
            assert_eq!(ledger(&pool).await, before);
        }
    }

    #[tokio::test]
    async fn upgrades_v1_database_to_v2_adding_sid_and_auth_time() {
        let pool = database().await;
        apply_sqlite_migrations(&pool).await.unwrap();
        // Roll the ledger and authorization_codes back to the v1 shape.
        pool.execute("DELETE FROM schema_migrations WHERE version = 2; ALTER TABLE authorization_codes DROP COLUMN sid; ALTER TABLE authorization_codes DROP COLUMN auth_time;")
            .await
            .unwrap();
        assert_eq!(ledger(&pool).await.len(), 1);
        apply_sqlite_migrations(&pool).await.unwrap();
        let columns: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info('authorization_codes') WHERE name IN ('sid','auth_time')")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(columns.len(), 2, "missing v2 columns: {columns:?}");
        let rows = ledger(&pool).await;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].0, 2);
        assert_eq!(rows[1].1, "0002_auth_code_sid_and_auth_time");
        // Idempotent: re-running leaves the ledger untouched.
        apply_sqlite_migrations(&pool).await.unwrap();
        assert_eq!(rows, ledger(&pool).await);
    }
}
