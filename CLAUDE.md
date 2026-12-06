# Claude Code Agent Memory — rust-oauth2-server

This file gives Claude Code (and any AI agent) the persistent context it needs
to work effectively on this codebase. Read it at the start of every session.

---

## Behavioral Guidelines

**These guidelines reduce common LLM coding mistakes. Apply them to all tasks.**

**Tradeoff:** These guidelines bias toward caution over speed. For trivial tasks, use judgment.

### 1. Think Before Coding

**Don't assume. Don't hide confusion. Surface tradeoffs.**

Before implementing:
- State your assumptions explicitly. If uncertain, ask.
- If multiple interpretations exist, present them - don't pick silently.
- If a simpler approach exists, say so. Push back when warranted.
- If something is unclear, stop. Name what's confusing. Ask.

### 2. Simplicity First

**Minimum code that solves the problem. Nothing speculative.**

- No features beyond what was asked.
- No abstractions for single-use code.
- No "flexibility" or "configurability" that wasn't requested.
- No error handling for impossible scenarios.
- If you write 200 lines and it could be 50, rewrite it.

Ask yourself: "Would a senior engineer say this is overcomplicated?" If yes, simplify.

### 3. Surgical Changes

**Touch only what you must. Clean up only your own mess.**

When editing existing code:
- Don't "improve" adjacent code, comments, or formatting.
- Don't refactor things that aren't broken.
- Match existing style, even if you'd do it differently.
- If you notice unrelated dead code, mention it - don't delete it.

When your changes create orphans:
- Remove imports/variables/functions that YOUR changes made unused.
- Don't remove pre-existing dead code unless asked.

The test: Every changed line should trace directly to the user's request.

### 4. Goal-Driven Execution

**Define success criteria. Loop until verified.**

Transform tasks into verifiable goals:
- "Add validation" → "Write tests for invalid inputs, then make them pass"
- "Fix the bug" → "Write a test that reproduces it, then make it pass"
- "Refactor X" → "Ensure tests pass before and after"

For multi-step tasks, state a brief plan:
```
1. [Step] → verify: [check]
2. [Step] → verify: [check]
3. [Step] → verify: [check]
```

Strong success criteria let you loop independently. Weak criteria ("make it work") require constant clarification.

**These guidelines are working if:** fewer unnecessary changes in diffs, fewer rewrites due to overcomplication, and clarifying questions come before implementation rather than after mistakes.

---

## Project Overview

A complete OAuth2 / OIDC authorization server written in Rust, using Actix-web
and the Actix actor model. Hosted in a Cargo workspace.

- **Branch for active development:** `main` (branch off `main` for every change)
- **Authoritative roadmap:** `docs/oauth2-spec-audit.md`
- **Version:** binary crate `rust_oauth2_server` `1.1.0` (root `Cargo.toml`); library crates `0.6.2`

---

## Repository Layout

```
crates/
  oauth2-actix/       HTTP handlers (actix-web) + Actix actors
  oauth2-core/        Core domain models (Client, Token, User, Claims, …)
  oauth2-config/      Runtime configuration (Config struct)
  oauth2-server/      High-level server wiring + lib.rs
  oauth2-storage-sqlx/  SQLite / PostgreSQL storage backend
  oauth2-storage-mongo/ MongoDB storage backend
  oauth2-storage-factory/ Storage backend selector
  oauth2-ports/       DynStorage trait abstraction
  oauth2-observability/ Metrics / tracing
  oauth2-events/      Event bus (Kafka / RabbitMQ / Redis Streams)
  oauth2-openapi/     OpenAPI spec export
  oauth2-social-login/ GitHub / Google / Microsoft social login

migrations/sql/       Flyway-style versioned SQL migrations (V1__…V32__)
tests/                Root-crate integration tests (see below)
docs/                 Design docs, spec audit
```

---

## Key Actors & Signatures

### `TokenActor` — `crates/oauth2-actix/src/actors/token_actor.rs`

```rust
// Constructor (3 args — issuer was added in Phase 1)
TokenActor::new(storage: DynStorage, jwt_secret: String, issuer: String) -> Self

// Constructor with event bus (4 args)
TokenActor::with_events(storage, jwt_secret, issuer, event_bus) -> Self

// Fluent builder
.with_access_tokens_opaque(bool) -> Self
```

**Every call site must supply `issuer`.** Call sites are not enumerable by hand
any more — 60+ test files construct a `TokenActor` — so after changing the
signature run `cargo check --all-targets --all-features` and fix every
compile error it reports. (`tests/security_http.rs` and
`crates/oauth2-server/src/lib.rs` are the stable ones to know about.)

### `Claims::new()` — `crates/oauth2-core/src/models/token.rs`

```rust
Claims::new(subject, client_id, scope, duration_seconds, issuer: &str) -> Self
```

(`issuer` is the fifth argument; it was added in Phase 1, previously hardcoded
`"rust_oauth2_server"`).

### `Client::is_public()` — `crates/oauth2-core/src/models/client.rs`

```rust
pub fn is_public(&self) -> bool {
    self.token_endpoint_auth_method == "none"
}
```

Public clients skip secret validation and must use PKCE.  
`token_endpoint_auth_method` defaults to `"client_secret_basic"` for
existing clients (column added in migration `V12__add_token_endpoint_auth_method.sql`).

---

## JWT Token Details (RFC 9068 — Phase 1 done)

- **JOSE header:** `typ: "at+JWT"` — set in `Claims::encode()` and
  `Claims::encode_with_key()`.
- **`iss` claim:** populated from the configured issuer URL, not a hardcoded
  string.
- **Introspection response** (`IntrospectionResponse`) now includes:
  `nbf`, `aud`, `jti`, `iss` (RFC 7662 §2.2).

---

## Test Files

| File | Purpose |
|---|---|
| `tests/rfc_compliance.rs` | RFC spec compliance tests (Phase 1) |
| `tests/security_http.rs` | Security / HTTP-level integration tests |
| `tests/device_flow.rs` | RFC 8628 Device Authorization Grant |
| `tests/opaque_tokens.rs` | Opaque access token issuance + introspection |
| `tests/bdd/` | Cucumber BDD feature tests (harness = false) |
| `tests/dpop_ath_replay.rs` | DPoP `ath` claim validation + storage-backed `jti` replay store (Phase 7.B.4) |
| `tests/agent_token_persistence.rs` | `act`/`cnf`/`resource` persisted on tokens, exposed via introspection (Phase 7.A) |
| `tests/agent_resources_registry.rs` | Protected-resource registry storage + `/admin/resources` CRUD (Phase 7.B.3) |
| `tests/agent_client_columns.rs` | `clients.allowed_actors` + `authorization_codes.requested_actor` persistence (Phase 7.C/7.A) |
| `tests/agent_trusted_issuers.rs` | Trusted-issuer registry storage + `/admin/trusted-issuers` CRUD (Phase 7.D) |
| `tests/agent_token_exchange.rs` | RFC 8693 token exchange: actor delegation, `may_act`/`allowed_actors`, audience/RAR narrowing (Phase 7.A) |
| `tests/agent_jwt_bearer_grant.rs` | `urn:ietf:params:oauth:grant-type:jwt-bearer` grant + ID-JAG acceptance (Phase 7.D) |
| `tests/agent_discovery.rs` | Discovery flags + per-resource Protected Resource Metadata (Phase 7.B/7.D) |
| `tests/agent_id_jag_issue.rs` | ID-JAG / identity-chaining JWT issuance via token exchange (Phase 7.D) |
| `tests/agent_txn_tokens.rs` | Transaction Token issuance, replacement, and the A2A profile (Phase 7.E) |
| `tests/agent_tac.rs` | Transaction Authorization Challenge: challenge intake, approval, polling grant (Phase 7.F) |
| `tests/agent_workload_identity.rs` | SAN mTLS auth, software statements, `sub_profile`, AI-agent TTL cap (Phase 7.G) |
| `tests/agent_cimd_flow.rs` | CIMD resolution integrated into `/authorize`, `/oauth/par`, `/oauth/token` (Phase 7.B.1) |
| `tests/agent_obo_consent.rs` | Named-agent consent: `requested_actor` at `/authorize`, `actor_token` at code exchange (Phase 7.C) |

### How to Run

```bash
# All integration tests
cargo test --all-features --locked

# Only RFC compliance tests
cargo test --test rfc_compliance

# Only security tests
cargo test --test security_http
```

---

## RFC Testing Architecture (`tests/rfc_compliance.rs`)

### Pattern

Every test follows this pattern (matches `security_http.rs` — do NOT use a
shared `App`-returning helper because Rust's type system makes that painful):

```rust
#[actix_web::test]
async fn my_rfc_test() {
    // 1. Build clients
    let client = Client::new(...);

    // 2. Set up context (returns raw components, not an App)
    let (token_actor, client_actor, auth_actor, jwt_secret, metrics, oidc_config) =
        setup_rfc_context(vec![client], "https://auth.example.com").await;
    let keyset = Arc::new(RwLock::new(KeySet::default()));

    // 3. Build App inline in each test
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(token_actor))
            .app_data(web::Data::new(client_actor))
            .app_data(web::Data::new(auth_actor))
            .app_data(web::Data::new(jwt_secret))
            .app_data(web::Data::new(metrics))
            .app_data(web::Data::new(oidc_config))
            .app_data(web::Data::new(keyset))
            .app_data(web::Data::new(false)) // stateless_validation: bool
            .service(web::scope("/oauth").route(...))
    ).await;

    // 4. Make requests and assert
    let resp = test::call_service(&app, ...).await;
    assert_eq!(resp.status(), 200);
}
```

### `setup_rfc_context()` signature

```rust
async fn setup_rfc_context(
    clients: Vec<Client>,
    issuer: &str,
) -> (TokenActorPool, Addr<ClientActor>, Addr<AuthActor>, String, Metrics, OidcConfig)
```

Uses `sqlite::memory:` — no temp files needed.  
Always creates a `user_rfc` / `user_rfc@example.test` user for authorization
code flows.

### `app_data` Required by Each Handler

| Handler | Required `app_data` types |
|---|---|
| `oauth::authorize` | TokenActorPool, ClientActor, AuthActor, String (jwt_secret), Metrics, OidcConfig, Arc<RwLock<KeySet>>, bool (stateless_validation) + **SessionMiddleware** |
| `oauth::token` | (same as above, minus SessionMiddleware for most grants) |
| `token::introspect` | (same) + `Config` |
| `wellknown::openid_configuration` | TokenActorPool, ClientActor, AuthActor, String, Metrics, OidcConfig, Arc<RwLock<KeySet>>, bool |
| `client::register_client` | ClientActor |

If a handler panics with `500` in tests, the most common cause is a missing
`app_data` entry — check this first.

**Phase 7 (agent/A2A OAuth):** handlers that read `AgentConfig` (token
exchange, jwt-bearer, ID-JAG, txn tokens, TAC, CIMD resolution, discovery)
take it as `Option<web::Data<AgentConfig>>` and fall back to
`AgentConfig::default()` (all flags off) when absent — per Global Constraints,
this keeps every pre-existing inline `App::new()` builder in
`tests/security_http.rs` and `tests/rfc_compliance.rs` compiling without
changes. Only tests that exercise a Phase 7 flag need to add
`.app_data(web::Data::new(agent_config))` explicitly.

---

## Phase 1 progress (historical)

See `docs/oauth2-spec-audit.md` §6 for the full checklist.

| Chunk | Description | Status |
|---|---|---|
| 1.A | Quick wins: `iss` in auth response, `typ: "at+JWT"`, issuer threading, `nbf/jti/aud/iss` in introspection, `login_hint`, `/.well-known/oauth-authorization-server` | **Done** |
| 1.B | Public client support (`token_endpoint_auth_method=none`), DB migration V12, registration validation | **Done** |
| 1.C | Issuer consistency full threading, UserInfo real claims from storage | **Done** |
| 1.D | OIDC `prompt=none/login`, `max_age` enforcement | **Done** |
| 1.E | `id_token_hint` validation in logout, cascade refresh token revocation | **Done** |
| 1.F | Discovery doc cleanup (`authorization_response_iss_parameter_supported`, `prompt_values_supported`, `none` in auth methods) | **Done** |

---

## CI Gate — Must Pass Before Any PR

```bash
cargo fmt --all -- --check     # auto-fix: cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings
cargo nextest run --all-features --locked -E 'not binary(bdd)'
cargo test --test bdd --all-features --locked      # cucumber (not nextest-compatible)
cargo test --doc --workspace --all-features --locked  # nextest skips doctests; --workspace required (root crate has no lib target)
```

While iterating, use the quick loop instead (`cargo check --all-targets` +
targeted `cargo nextest run`) and run the full gate once before committing.
If cargo-nextest is unavailable, `cargo test --all-features --locked` covers
steps 3–5 in one (slower) command.

---

## Common Pitfalls

1. **New `app_data` parameter** → add it to every test in `tests/security_http.rs`
   (15+ independent `App::new()` builders) AND `tests/rfc_compliance.rs`.

2. **`TokenActor::new()` signature change** → `cargo check --all-targets
   --all-features` lists every call site (`crates/oauth2-server/src/lib.rs`
   plus 60+ root-crate test files); fix all of them.

3. **DB migration** → every column added to `clients` / `tokens` / `users` needs
   a new `migrations/sql/Vn__description.sql` file AND the `save_*` functions in
   `crates/oauth2-storage-sqlx/src/sqlx.rs` (both SQLite and Postgres branches)
   AND the MongoDB equivalent in `crates/oauth2-storage-mongo/`. Current
   highest migration: **V32** (`V23`–`V31` are the Phase 7 agent/A2A
   migrations — delegation columns on `tokens`, `resources`,
   `trusted_issuers`, `allowed_actors` on `clients`, `requested_actor` on
   `authorization_codes`, `dpop_jtis`, `transaction_authorizations`, workload
   identity columns, `cimd_managed`; `V32` adds RFC 9470 step-up to
   `transaction_authorizations`; see `docs/oauth2-spec-audit.md` §10.3).

3a. **New `Storage` trait method** → also add a delegating override in
    `ObservedStorage` (`crates/oauth2-observability/src/storage.rs`), even
    though the trait's default implementation would compile without one.
    Without an override the method silently loses tracing spans and metrics
    whenever storage is wrapped for observability — every Phase 7 storage
    method (`save_resource`, `get_resource_by_uri`, `list_resources`,
    `delete_resource`, `save_trusted_issuer`, `get_trusted_issuer`,
    `list_trusted_issuers`, `delete_trusted_issuer`,
    `dpop_jti_check_and_insert`, `save_transaction_authorization`, …) follows
    this pattern.

4. **RFC test type errors** — do NOT return `impl Service<actix_http::Request>`
   from a helper. Return the raw component tuple and build `App` inline in each
   test function.

5. **`jsonwebtoken` crate** — used in production code by `oauth2-actix`
   (e.g., OIDC logout `id_token_hint` validation), so do **not** remove it
   or move it to dev-dependencies only. Tests also use it for header/claims
   inspection (`decode_header()`, `Validation`).

6. **`sqlite::memory:`** — preferred for RFC tests (no temp files, faster).
   Use a file path (`/tmp/oauth2_*.db`) only when the test needs to persist
   across actor restarts.

---

## RFC Reference Map

| RFC | Feature | Implementation Location |
|---|---|---|
| RFC 6749 | Core OAuth2 flows | `crates/oauth2-actix/src/handlers/oauth.rs` |
| RFC 7009 | Token Revocation | `crates/oauth2-actix/src/handlers/token.rs` |
| RFC 7519 | JWT | `crates/oauth2-core/src/models/token.rs` |
| RFC 7591 | Dynamic Client Registration | `crates/oauth2-actix/src/handlers/client.rs` |
| RFC 7636 | PKCE | `crates/oauth2-actix/src/handlers/oauth.rs` |
| RFC 7662 | Introspection | `crates/oauth2-actix/src/handlers/token.rs` + `crates/oauth2-core/src/models/token.rs` |
| RFC 8414 | AS Metadata | `crates/oauth2-actix/src/handlers/wellknown.rs` |
| RFC 8628 | Device Flow | `crates/oauth2-actix/src/handlers/device.rs` |
| RFC 9068 | JWT Profile for Access Tokens | `crates/oauth2-core/src/models/token.rs` |
| RFC 9207 | AS Issuer Identification | `crates/oauth2-actix/src/handlers/oauth.rs` (authorize redirect) |
| RFC 9700 | Security BCP | `crates/oauth2-actix/src/handlers/oauth.rs` + middleware |
| OIDC Core | ID tokens, UserInfo | `crates/oauth2-actix/src/handlers/wellknown.rs` + `oauth.rs` |
| RFC 8693 | Token Exchange (agent delegation) | `crates/oauth2-actix/src/handlers/token_exchange.rs` |
| RFC 7523 §2.1 | JWT authorization grant + ID-JAG acceptance | `crates/oauth2-actix/src/handlers/jwt_bearer.rs` |
| RFC 9728 | Protected Resource Metadata (incl. per-resource) | `crates/oauth2-actix/src/handlers/wellknown.rs` + `admin_resources.rs` |

Phase 7 (agent/A2A OAuth) is documented separately in
[`docs/agents/README.md`](docs/agents/README.md) (operator/integrator guide)
and `docs/oauth2-spec-audit.md` §10 (chunk tracker) rather than duplicated
here.
