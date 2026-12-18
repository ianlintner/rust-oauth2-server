use async_trait::async_trait;
use chrono::{DateTime, Utc};
use std::sync::Arc;

use oauth2_core::{
    AuditLogEntry, AuthorizationCode, Client, DenylistEntry, DeviceAuthorization, ListQuery,
    OAuth2Error, Page, ProtectedResource, Token, TransactionAuthorization, TrustedIssuer, User,
};

/// Trait implemented by all persistence backends.
///
/// This intentionally mirrors the operations currently used by actors/handlers.
#[async_trait]
pub trait Storage: Send + Sync {
    /// Initialize the backing store (e.g., bootstrap schema / create indexes).
    async fn init(&self) -> Result<(), OAuth2Error>;

    // Client operations
    async fn save_client(&self, client: &Client) -> Result<(), OAuth2Error>;
    async fn get_client(&self, client_id: &str) -> Result<Option<Client>, OAuth2Error>;
    /// Read a client from the authoritative (write) store, bypassing any read
    /// replica. Use it when the result seeds a credential-validation cache right
    /// after a write: a lagging replica could otherwise cache a pre-rotation
    /// secret verifier. Defaults to `get_client` for backends without replicas.
    async fn get_client_authoritative(
        &self,
        client_id: &str,
    ) -> Result<Option<Client>, OAuth2Error> {
        self.get_client(client_id).await
    }
    /// Number of client rows materialized from a Client ID Metadata Document
    /// (`cimd_managed = true`). Used to cap how many such rows may accumulate.
    ///
    /// Defaults to `0` so backends that do not track the flag compile
    /// unchanged; a backend that returns `0` disables the cap.
    async fn count_cimd_clients(&self) -> Result<u64, OAuth2Error> {
        Ok(0)
    }

    /// Update an existing client's metadata (RFC 7592).
    async fn update_client(&self, client: &Client) -> Result<(), OAuth2Error>;

    /// Update a client's metadata (RFC 7592) without touching the credential
    /// or the `enabled` flag, so a stale copy of the client cannot restore a
    /// rotated secret or re-enable a disabled client.
    ///
    /// Backends should override this with a single statement that omits those
    /// columns. The default reads the stored row and writes it back with its
    /// current `client_secret`/`enabled`, which is not atomic.
    async fn update_client_metadata(&self, client: &Client) -> Result<(), OAuth2Error> {
        let stored = self
            .get_client(&client.client_id)
            .await?
            .ok_or_else(|| OAuth2Error::invalid_client("Client not found"))?;
        let mut merged = client.clone();
        merged.client_secret = stored.client_secret;
        merged.enabled = stored.enabled;
        self.update_client(&merged).await
    }

    /// Delete a client by `client_id` (RFC 7592).
    async fn delete_client(&self, client_id: &str) -> Result<(), OAuth2Error>;

    // User operations
    // NOTE: These methods are implemented by all backends and covered by contract tests,
    // but the current HTTP flows don't yet wire in real user persistence.
    #[allow(dead_code)]
    async fn save_user(&self, user: &User) -> Result<(), OAuth2Error>;
    #[allow(dead_code)]
    async fn get_user_by_username(&self, username: &str) -> Result<Option<User>, OAuth2Error>;

    /// Look up a user by their unique id.
    /// Default implementation returns None so older backends are not broken.
    async fn get_user_by_id(&self, user_id: &str) -> Result<Option<User>, OAuth2Error> {
        let _ = user_id;
        Ok(None)
    }

    /// Look up a user by their email address.
    /// Default implementation returns None so older backends are not broken.
    async fn get_user_by_email(&self, email: &str) -> Result<Option<User>, OAuth2Error> {
        let _ = email;
        Ok(None)
    }

    // Token operations
    async fn save_token(&self, token: &Token) -> Result<(), OAuth2Error>;
    async fn get_token_by_access_token(
        &self,
        access_token: &str,
    ) -> Result<Option<Token>, OAuth2Error>;
    async fn get_token_by_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<Token>, OAuth2Error>;
    async fn revoke_token(&self, token: &str) -> Result<(), OAuth2Error>;

    /// Atomically consume a refresh token during rotation: revoke the row
    /// holding `refresh_token` only if it is still active. Returns `true` for
    /// the single caller that performed the revocation, `false` if the row was
    /// already revoked (reuse) or missing. Real backends override this with one
    /// conditional write; the default is a non-atomic fallback for test doubles.
    async fn consume_refresh_token(&self, refresh_token: &str) -> Result<bool, OAuth2Error> {
        match self.get_token_by_refresh_token(refresh_token).await? {
            Some(t) if !t.revoked => {
                self.revoke_token(refresh_token).await?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Revoke a token by its storage ID (as shown in the admin token list).
    /// Returns the number of newly revoked rows, or zero if missing/already revoked.
    /// Default impl is a no-op so existing backends are not broken.
    async fn revoke_token_by_id(&self, id: &str) -> Result<u64, OAuth2Error> {
        let _ = id;
        Ok(0)
    }

    /// Assign (or update) the token-family UUID on an existing token row.
    /// Used during refresh-token rotation when a legacy token has no family yet,
    /// so that replay detection can revoke the entire grant lineage.
    /// Default impl is a no-op so existing backends are not broken.
    async fn set_token_family(&self, access_token: &str, family: &str) -> Result<(), OAuth2Error> {
        let (_, _) = (access_token, family);
        Ok(())
    }

    /// Revoke every token in a refresh-token family (replay detection).
    /// Returns number of rows affected. Default impl is a no-op so existing
    /// backends are not broken.
    async fn revoke_token_family(&self, family: &str) -> Result<u64, OAuth2Error> {
        let _ = family;
        Ok(0)
    }

    /// Return the at-rest access-token verifiers for every token in `family`.
    ///
    /// Used to evict the L1/L2 validation caches on a family (cascade)
    /// revocation. The cache keys are the stored verifiers (`h1$…`), which are
    /// the only thing a cascade can enumerate — the raw access tokens are not
    /// recoverable from storage. Default impl returns an empty list so older
    /// backends stay source-compatible (a missing listing only degrades cache
    /// eviction to a TTL-bounded window, not correctness of the DB revocation).
    async fn list_token_family_access_tokens(
        &self,
        family: &str,
    ) -> Result<Vec<String>, OAuth2Error> {
        let _ = family;
        Ok(Vec::new())
    }

    /// Revoke all tokens belonging to a specific user.
    /// Used by OIDC logout when `id_token_hint` identifies a user.
    /// Returns number of rows affected. Default impl is a no-op.
    async fn revoke_tokens_by_user_id(&self, user_id: &str) -> Result<u64, OAuth2Error> {
        let _ = user_id;
        Ok(0)
    }

    // Authorization code operations
    async fn save_authorization_code(
        &self,
        auth_code: &AuthorizationCode,
    ) -> Result<(), OAuth2Error>;
    async fn get_authorization_code(
        &self,
        code: &str,
    ) -> Result<Option<AuthorizationCode>, OAuth2Error>;
    /// Atomically consume an authorization code. Returns `true` only for the
    /// single caller that flipped the code from unused to used; `false` means
    /// it was already used (or does not exist). Implementations MUST do this
    /// as one conditional write (RFC 6749 §4.1.2 single use).
    async fn mark_authorization_code_used(&self, code: &str) -> Result<bool, OAuth2Error>;

    // OAuth2 Device Authorization Grant (RFC 8628) operations.
    // Default implementations are no-ops so older backends stay source-compatible.
    async fn save_device_authorization(
        &self,
        device_auth: &DeviceAuthorization,
    ) -> Result<(), OAuth2Error> {
        let _ = device_auth;
        Ok(())
    }

    async fn get_device_authorization_by_device_code(
        &self,
        device_code: &str,
    ) -> Result<Option<DeviceAuthorization>, OAuth2Error> {
        let _ = device_code;
        Ok(None)
    }

    async fn get_device_authorization_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<Option<DeviceAuthorization>, OAuth2Error> {
        let _ = user_code;
        Ok(None)
    }

    async fn approve_device_authorization(
        &self,
        user_code: &str,
        user_id: &str,
    ) -> Result<(), OAuth2Error> {
        let (_, _) = (user_code, user_id);
        Ok(())
    }

    async fn deny_device_authorization(&self, user_code: &str) -> Result<(), OAuth2Error> {
        let _ = user_code;
        Ok(())
    }

    async fn mark_device_authorization_used(&self, device_code: &str) -> Result<(), OAuth2Error> {
        let _ = device_code;
        Ok(())
    }

    /// Persist RFC 8628 §3.5 poll state for a device code: the server-clock
    /// timestamp of this poll and the currently effective polling interval.
    async fn set_device_authorization_poll_state(
        &self,
        device_code: &str,
        last_polled_at: chrono::DateTime<chrono::Utc>,
        interval_seconds: i32,
    ) -> Result<(), OAuth2Error> {
        let _ = (device_code, last_polled_at, interval_seconds);
        Ok(())
    }

    // --- Transaction Authorization Challenge
    //     (draft-rosomakho-oauth-txn-challenge-00) ---
    // Default implementations are no-ops so older backends stay source-compatible.

    async fn save_transaction_authorization(
        &self,
        txn_auth: &TransactionAuthorization,
    ) -> Result<(), OAuth2Error> {
        let _ = txn_auth;
        Ok(())
    }

    async fn get_transaction_authorization(
        &self,
        transaction_authorization_id: &str,
    ) -> Result<Option<TransactionAuthorization>, OAuth2Error> {
        let _ = transaction_authorization_id;
        Ok(None)
    }

    /// Record the human decision. `approved = false` denies.
    async fn settle_transaction_authorization(
        &self,
        transaction_authorization_id: &str,
        user_id: &str,
        approved: bool,
    ) -> Result<(), OAuth2Error> {
        let (_, _, _) = (transaction_authorization_id, user_id, approved);
        Ok(())
    }

    async fn mark_transaction_authorization_used(
        &self,
        transaction_authorization_id: &str,
    ) -> Result<(), OAuth2Error> {
        let _ = transaction_authorization_id;
        Ok(())
    }

    // --- Trusted issuers registry (RFC 7523 JWT bearer grants / agent-A2A OAuth) ---
    // Default implementations are no-ops so older backends stay source-compatible.

    async fn save_trusted_issuer(&self, trusted_issuer: &TrustedIssuer) -> Result<(), OAuth2Error> {
        let _ = trusted_issuer;
        Ok(())
    }

    async fn get_trusted_issuer(&self, issuer: &str) -> Result<Option<TrustedIssuer>, OAuth2Error> {
        let _ = issuer;
        Ok(None)
    }

    async fn list_trusted_issuers(&self) -> Result<Vec<TrustedIssuer>, OAuth2Error> {
        Ok(vec![])
    }

    async fn delete_trusted_issuer(&self, id: &str) -> Result<(), OAuth2Error> {
        let _ = id;
        Ok(())
    }

    // Listing / counting operations for admin dashboard.
    // Default implementations return empty / zero so that backends can opt in
    // incrementally.

    /// List all registered clients.
    async fn list_all_clients(&self) -> Result<Vec<Client>, OAuth2Error> {
        Ok(vec![])
    }

    /// List all users.
    async fn list_all_users(&self) -> Result<Vec<User>, OAuth2Error> {
        Ok(vec![])
    }

    /// List all tokens (active and revoked).
    async fn list_all_tokens(&self) -> Result<Vec<Token>, OAuth2Error> {
        Ok(vec![])
    }

    // --- Paginated listing methods (for admin API) ---
    // Default impls fall back to list_all_* + in-memory paging so backends can
    // opt in to native paging incrementally.

    async fn list_clients_page(&self, q: &ListQuery) -> Result<Page<Client>, OAuth2Error> {
        let all = self.list_all_clients().await?;
        Ok(Page::from_vec(all, q))
    }

    async fn list_users_page(&self, q: &ListQuery) -> Result<Page<User>, OAuth2Error> {
        let all = self.list_all_users().await?;
        Ok(Page::from_vec(all, q))
    }

    async fn list_tokens_page(&self, q: &ListQuery) -> Result<Page<Token>, OAuth2Error> {
        let all = self.list_all_tokens().await?;
        Ok(Page::from_vec(all, q))
    }

    async fn list_device_authorizations_page(
        &self,
        q: &ListQuery,
    ) -> Result<Page<DeviceAuthorization>, OAuth2Error> {
        let all = self.list_all_device_authorizations().await?;
        Ok(Page::from_vec(all, q))
    }

    /// List all device authorizations. Default returns empty vec; backends override.
    async fn list_all_device_authorizations(
        &self,
    ) -> Result<Vec<DeviceAuthorization>, OAuth2Error> {
        Ok(vec![])
    }

    /// Force-expire a pending device code (admin action).
    async fn expire_device_authorization(&self, _device_code: &str) -> Result<(), OAuth2Error> {
        Ok(())
    }

    /// Lightweight liveness/readiness check.
    ///
    /// Implementations may override to do something cheaper than `init()`.
    async fn healthcheck(&self) -> Result<(), OAuth2Error> {
        self.init().await
    }

    // --- Admin: user management ---

    /// Update an existing user's mutable fields (email, role, enabled,
    /// password_hash). Default no-op.
    async fn update_user(&self, user: &User) -> Result<(), OAuth2Error> {
        let _ = user;
        Ok(())
    }

    /// Delete a user by id. Default no-op.
    async fn delete_user(&self, user_id: &str) -> Result<(), OAuth2Error> {
        let _ = user_id;
        Ok(())
    }

    /// Soft-enable or disable a user. Default no-op.
    async fn set_user_enabled(&self, user_id: &str, enabled: bool) -> Result<(), OAuth2Error> {
        let (_, _) = (user_id, enabled);
        Ok(())
    }

    /// Change a user's role (e.g. "admin" / "user"). Default no-op.
    async fn set_user_role(&self, user_id: &str, role: &str) -> Result<(), OAuth2Error> {
        let (_, _) = (user_id, role);
        Ok(())
    }

    /// Replace a user's password hash. Default no-op.
    async fn set_user_password_hash(
        &self,
        user_id: &str,
        password_hash: &str,
    ) -> Result<(), OAuth2Error> {
        let (_, _) = (user_id, password_hash);
        Ok(())
    }

    // --- Admin: client management extensions ---

    /// Soft-enable or disable a client. Default no-op.
    async fn set_client_enabled(&self, client_id: &str, enabled: bool) -> Result<(), OAuth2Error> {
        let (_, _) = (client_id, enabled);
        Ok(())
    }

    /// Replace a client's secret (hashed or plaintext per impl convention).
    /// Default no-op.
    async fn set_client_secret(
        &self,
        client_id: &str,
        client_secret: &str,
    ) -> Result<(), OAuth2Error> {
        let (_, _) = (client_id, client_secret);
        Ok(())
    }

    // --- Admin: denylist ---

    async fn add_denylist_entry(&self, entry: &DenylistEntry) -> Result<(), OAuth2Error> {
        let _ = entry;
        Ok(())
    }

    async fn remove_denylist_entry(&self, id: &str) -> Result<(), OAuth2Error> {
        let _ = id;
        Ok(())
    }

    async fn list_denylist(&self, q: &ListQuery) -> Result<Page<DenylistEntry>, OAuth2Error> {
        let _ = q;
        Ok(Page::from_vec(vec![], q))
    }

    /// Returns the matching active denylist entry (not expired) if any.
    async fn find_denylist_entry(
        &self,
        kind: &str,
        value: &str,
    ) -> Result<Option<DenylistEntry>, OAuth2Error> {
        let (_, _) = (kind, value);
        Ok(None)
    }

    // --- Admin: audit log ---

    async fn write_audit_log(&self, entry: &AuditLogEntry) -> Result<(), OAuth2Error> {
        let _ = entry;
        Ok(())
    }

    async fn list_audit_log(&self, q: &ListQuery) -> Result<Page<AuditLogEntry>, OAuth2Error> {
        let _ = q;
        Ok(Page::from_vec(vec![], q))
    }

    // --- Admin: bulk token revocation ---

    /// Revoke every non-expired token issued to a given client.
    /// Returns number of rows affected. Default no-op.
    async fn revoke_tokens_by_client_id(&self, client_id: &str) -> Result<u64, OAuth2Error> {
        let _ = client_id;
        Ok(0)
    }

    // --- DPoP proof replay prevention (RFC 9449 §11.1) ---

    /// Record a DPoP proof `jti` and report whether it was fresh.
    ///
    /// Returns `Ok(true)` when the `jti` had not been seen before (the proof
    /// may be accepted) and `Ok(false)` when it is a replay. Backends should
    /// also drop rows past their `expires_at` opportunistically.
    ///
    /// The default implementation accepts every `jti`, so a backend that does
    /// not override it contributes no replay detection of its own: such
    /// deployments fall back to the caller's per-process in-memory store
    /// (`DpopReplayStore` always checks that first, whether or not storage is
    /// configured). Detection across restarts and across AS instances requires
    /// an override.
    async fn dpop_jti_check_and_insert(
        &self,
        jti: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, OAuth2Error> {
        let _ = (jti, expires_at);
        Ok(true)
    }

    // --- Backend capability flags ---
    //
    // These let the admin UI hide sections that would silently no-op on the
    // current backend (e.g. Mongo, which has not yet implemented denylist
    // / audit log). Default `false` so backends opt in explicitly.

    /// Whether this backend persists denylist entries.
    async fn supports_denylist(&self) -> bool {
        false
    }

    /// Whether this backend persists audit-log entries.
    async fn supports_audit_log(&self) -> bool {
        false
    }

    // --- Protected resources registry (RFC 8707 / RFC 9728, agent/A2A OAuth) ---
    //
    // Default implementations are no-ops so older backends stay source-compatible.

    async fn save_resource(&self, r: &ProtectedResource) -> Result<(), OAuth2Error> {
        let _ = r;
        Ok(())
    }

    async fn get_resource_by_uri(
        &self,
        uri: &str,
    ) -> Result<Option<ProtectedResource>, OAuth2Error> {
        let _ = uri;
        Ok(None)
    }

    async fn get_resource_by_id(&self, id: &str) -> Result<Option<ProtectedResource>, OAuth2Error> {
        let _ = id;
        Ok(None)
    }

    async fn list_resources(&self) -> Result<Vec<ProtectedResource>, OAuth2Error> {
        Ok(vec![])
    }

    async fn delete_resource(&self, id: &str) -> Result<(), OAuth2Error> {
        let _ = id;
        Ok(())
    }
}

pub type DynStorage = Arc<dyn Storage>;
