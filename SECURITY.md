# Security Policy

## Reporting a vulnerability

Use [GitHub Private Vulnerability Reporting](https://github.com/ianlintner/rust-oauth2-server/security/advisories/new).
Do not open a public issue. Include the affected commit or version, configuration,
impact and minimal reproduction. Redact keys, credentials and personal data.
We aim to acknowledge reports within 3 business days and provide an initial
assessment within 10 business days. We will coordinate disclosure and publication
of an advisory with the reporter once a fix or mitigation is available.

## Supported versions

| Period | Security fixes |
| --- | --- |
| Today, before the planned 2.0 release | `main` only; no backports to 1.x |
| After 2.0 ships | Best-effort security patches for the latest minor release line only (`2.0.x` until superseded) |

## Deployment checklist and configuration

## Required Environment Variables

### JWT Secret (REQUIRED for Production)

The server will issue a **WARNING** on startup if JWT secret is not properly configured:

```bash
# Generate a secure random secret (minimum 32 characters)
export OAUTH2_JWT_SECRET=$(openssl rand -hex 32)
```

**Important:**

- The server uses a fail-safe default for testing: `insecure-default-for-testing-only-change-in-production`
- This default triggers a validation warning on startup
- **NEVER use the default in production!**
- The validation requires secrets to be at least 32 characters
- Set `OAUTH2_JWT_SECRET` environment variable before running the server

**Why this is required:**

- JWT tokens are signed with this secret
- Weak or default secrets compromise the entire authentication system
- The server validates the configuration and logs warnings if defaults are detected

### Session Key (RECOMMENDED for Production)

For production deployments, set a persistent session key to maintain sessions across server restarts:

```bash
# Generate a 64-byte (128 hex character) session key
export OAUTH2_SESSION_KEY=$(openssl rand -hex 64)
```

**Why this is important:**

- Without this, a random key is generated on each startup
- Users will be logged out when the server restarts
- Sessions won't work properly in multi-instance deployments

### Database Credentials

Update default database credentials before production:

```sql
-- V5__insert_default_data.sql contains INSECURE defaults
-- Generate secure credentials:
openssl rand -hex 32  # For client secrets
```

**Action items:**

1. Remove or regenerate the default client credentials in the migration
2. Generate proper Argon2 password hashes for test users
3. Consider removing V5__insert_default_data.sql entirely in production

## Security Best Practices

### 1. Client Secret Validation

The server uses **constant-time comparison** for client secrets to prevent timing attacks:

```rust
use subtle::ConstantTimeEq;
let secret_match = client.client_secret.as_bytes()
    .ct_eq(msg.client_secret.as_bytes())
    .into();
```

### 2. Token Storage

**DO NOT** store access tokens in localStorage (XSS vulnerability). The application uses:

- httpOnly cookies for session management
- Server-side token storage
- Secure cookie flags in production

### 3. PKCE for Authorization Code Flow

PKCE (RFC 7636) is implemented using S256 challenge method:

- Prevents authorization code interception attacks
- Required for public clients
- Recommended for all clients

### 4. Flyway Docker Image Pinning

The migration script uses a **pinned Docker image digest** to prevent supply chain attacks:

```bash
FLYWAY_IMAGE="flyway/flyway:10-alpine@sha256:..."
```

**Update process:**

1. Review Flyway release notes
2. Test migrations in staging
3. Update the digest in scripts/migrate.sh
4. Document the change in git commit

## Production Checklist

Before deploying to production:

- [ ] Set `OAUTH2_JWT_SECRET` (minimum 32 characters)
- [ ] Set `OAUTH2_SESSION_KEY` (128 hex characters)
- [ ] Remove or secure default credentials in V5__insert_default_data.sql
- [ ] Enable HTTPS (configure reverse proxy)
- [ ] Set up proper database with authentication
- [ ] Configure CORS appropriately for your domains
- [ ] Review and update redirect URIs for OAuth clients
- [ ] Set up rate limiting
- [ ] Enable audit logging
- [ ] Configure monitoring and alerting
- [ ] Rotate secrets regularly (implement key rotation)

## Monitoring Security

### Metrics to Monitor

```
oauth2_server_oauth_failed_authentications  # Failed login attempts
oauth2_server_oauth_token_revoked_total     # Revoked tokens
oauth2_server_http_requests_total           # Request patterns
```

### Log Analysis

Watch for:

- Multiple failed authentication attempts from same IP
- Unusual token issuance patterns
- Invalid client credential attempts
- Suspicious redirect URIs

## Incident Response

If credentials are compromised:

1. **Immediately:**
   - Rotate `OAUTH2_JWT_SECRET`
   - Rotate `OAUTH2_SESSION_KEY`
   - Revoke all active tokens
   - Review audit logs

2. **Within 24 hours:**
   - Notify affected users
   - Rotate client secrets
   - Update documentation
   - Implement additional monitoring

3. **Post-incident:**
   - Conduct security review
   - Update security procedures
   - Consider implementing 2FA

## References

- [RFC 6749 - OAuth 2.0](https://tools.ietf.org/html/rfc6749)
- [RFC 7636 - PKCE](https://tools.ietf.org/html/rfc7636)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [NIST Password Guidelines](https://pages.nist.gov/800-63-3/sp800-63b.html)

## Dependency advisories

Review [cargo-audit exceptions](.cargo/audit.toml) and [cargo-deny policy](deny.toml)
at the deployed commit for scope, rationale and review dates. Exceptions are not
patches. Use `Cargo.lock` and the enabled feature graph to distinguish first-party
use from transitive dependencies when assessing exposure.

### Previously Resolved Vulnerabilities

The following vulnerabilities have been resolved through dependency updates:

1. **proc-macro-error (RUSTSEC-2024-0370)** - RESOLVED ✅
   - Fixed by updating utoipa from 4.x to 5.4
   - Status: No longer a transitive dependency

2. **rustls-pemfile (RUSTSEC-2025-0134)** - RESOLVED ✅
   - Fixed by updating reqwest from 0.11 to 0.12 and oauth2 from 4.4 to 5.0
   - Status: Now using maintained version via updated dependencies

3. **yaml-rust (RUSTSEC-2024-0320)** - RESOLVED ✅
   - Fixed by updating config from 0.13 to 0.15
   - Status: config 0.15 no longer depends on yaml-rust

**Action:** Run `cargo audit` regularly and update dependencies when patches become available.
