# Admin & API

## For AI Agents

> **Prompt:** "Use the admin API to register a new OAuth2 client and view all existing clients"

**Common admin tasks:**

| Task | Prompt Example |
|------|----------------|
| Register client | "Register a new OAuth2 client with name 'My App' and redirect URI http://localhost:3000/callback" |
| List clients | "Show me all registered OAuth2 clients" |
| Revoke token | "Revoke the access token with ID abc123" |
| View dashboard | "Get dashboard statistics showing total clients, tokens, and users" |
| Rotate keys | "Rotate the JWT signing keys" |
| List users | "Show all users in the system" |
| Login as admin | "Log in as the admin user to get an authenticated session" |

**Key endpoints:**
- Admin UI: `http://localhost:8080/admin`
- Client registration: `POST /admin/clients/register`
- Dashboard stats: `GET /admin/api/dashboard`
- OpenAPI docs: `http://localhost:8080/swagger-ui`

**Authentication:** All `/admin/*` routes are wrapped by `AdminGuard`, which
accepts either an authenticated admin **session** (`role == "admin"` or an
email listed in `OAUTH2_ADMIN_EMAILS`) or a **bearer token** issued to a
`client_id` in `OAUTH2_ADMIN_CLIENT_IDS` that carries the `admin` scope (empty
list = denied). Unauthenticated session callers are redirected to
`/auth/login`; an invalid bearer token gets `401 invalid_token`, and an
authenticated non-admin gets `403 insufficient_permissions` on `/admin/api/*`
paths or a 302 to `/error?error=forbidden&error_code=403` on HTML paths.
`/events/*` has its own bearer-token check
(`OAUTH2_EVENTS_INGEST_BEARER_TOKEN`), not the admin guard.

---

This page covers the operator-facing HTTP surface: the admin UI, JSON admin API, health endpoints, and the generated OpenAPI docs.

## Admin authentication

All `/admin/*` routes are protected by `AdminGuard`.

- unauthenticated session requests are redirected to `/auth/login`; invalid bearer tokens receive `401 invalid_token`
- authenticated non-admins receive `403 insufficient_permissions` on `/admin/api/*` paths, or a 302 to `/error?error=forbidden&error_code=403` on HTML paths
- only admin users should use the admin UI and admin JSON API
- the seed admin account is configured with `OAUTH2_SEED_USERNAME`, `OAUTH2_SEED_PASSWORD`, and `OAUTH2_SEED_EMAIL`

## UI routes

| Route                                                    | Method        | Purpose                           |
| -------------------------------------------------------- | ------------- | --------------------------------- |
| `/`                                                      | `GET`         | Redirects to `/profile`.          |
| `/profile`                                               | `GET`         | Authenticated user landing page.  |
| `/auth/login`                                            | `GET`, `POST` | Login page and login form submit. |
| `/admin`                                                 | `GET`         | Admin dashboard shell.            |
| `/admin/clients`, `/admin/tokens`, `/admin/users`        | `GET`         | Dashboard SPA views.              |
| `/admin/keys`, `/admin/denylist`, `/admin/audit`         | `GET`         | Dashboard SPA views.              |
| `/admin/device`, `/admin/events`, `/admin/metrics`       | `GET`         | Dashboard SPA views.              |
| `/swagger-ui`                                            | `GET`         | Interactive OpenAPI UI.           |
| `/api-docs/openapi.json`                                 | `GET`         | Raw OpenAPI document.             |

The UI routes exist only for `GET`; the data behind them comes from the
`/admin/api/*` endpoints below.

## Admin JSON endpoints

Most of these endpoints are under `/admin/api` and are protected by `AdminGuard`.

| Route                                        | Methods              | Purpose                                   |
| -------------------------------------------- | -------------------- | ----------------------------------------- |
| `/admin/api/dashboard`                       | `GET`                | Dashboard totals.                         |
| `/admin/api/capabilities`                    | `GET`                | Enabled feature flags.                    |
| `/admin/api/clients`                         | `GET`, `POST`        | List / create clients.                    |
| `/admin/api/clients/{id}`                    | `GET`, `PUT`, `DELETE` | Read / update / delete a client.        |
| `/admin/api/clients/{id}/enabled`            | `POST`               | Enable / disable a client.                |
| `/admin/api/clients/{id}/regenerate-secret`  | `POST`               | Rotate the client secret.                 |
| `/admin/api/tokens`                          | `GET`                | List tokens.                              |
| `/admin/api/tokens/{id}`                     | `GET`                | Read a token.                             |
| `/admin/api/tokens/{id}/revoke`              | `POST`               | Revoke a token by id.                     |
| `/admin/api/tokens/revoke-by-user`           | `POST`               | Bulk-revoke a user's tokens.              |
| `/admin/api/tokens/revoke-by-client`         | `POST`               | Bulk-revoke a client's tokens.            |
| `/admin/api/users`                           | `GET`, `POST`        | List / create users.                      |
| `/admin/api/users/{id}`                      | `GET`, `PUT`, `DELETE` | Read / update / delete a user.          |
| `/admin/api/users/{id}/enabled`, `/role`     | `POST`               | Enable / disable, set role.               |
| `/admin/api/users/{id}/password`             | `POST`               | Reset a user's password.                  |
| `/admin/api/keys`                            | `GET`                | List JWT signing keys.                    |
| `/admin/api/keys/rotate`                     | `POST`               | Rotate JWT signing keys.                  |
| `/admin/api/denylist`, `/admin/api/denylist/{id}` | `GET`, `POST`, `DELETE` | Manage the denylist.              |
| `/admin/api/audit`                           | `GET`                | Audit log.                                |
| `/admin/api/device`, `/admin/api/device/{code}/expire` | `GET`, `POST` | Device authorizations.            |
| `/admin/api/events/recent`                   | `GET`                | Recent events feed.                       |
| `/admin/resources` (and `/admin/resources/{id}`) | `GET`, `POST`, `DELETE` | Protected-resource registry (RFC 8707/9728); registered directly under `/admin`, not `/admin/api`. |
| `/admin/trusted-issuers` (and `/{id}`)   | `GET`, `POST`, `DELETE` | Trusted issuers (RFC 7523 JWT bearer); registered directly under `/admin`, not `/admin/api`.      |

Outside `/admin/api`, client creation also exists as `POST
/admin/clients/register` (same admin guard; the path the UI and Quickstart
use), and the resource and trusted-issuer registries above live directly under
`/admin`.

!!! note
Admin access is either an admin session cookie or (for machine callers) a
bearer token from a client listed in `OAUTH2_ADMIN_CLIENT_IDS` carrying the
`admin` scope.

## Register a client

Log in first, then submit the registration request with your session cookie:

```bash
curl -X POST http://localhost:8080/admin/clients/register \
  -H "Content-Type: application/json" \
  -b cookie.jar \
  -d '{
    "client_name": "My Application",
    "redirect_uris": ["http://localhost:3000/callback"],
    "grant_types": ["authorization_code", "client_credentials"],
    "scope": "openid profile read write"
  }'
```

## Health and operations endpoints

| Route            | Method | Purpose                                                     |
| ---------------- | ------ | ----------------------------------------------------------- |
| `/health`        | `GET`  | Liveness-style check. Returns service status and timestamp. |
| `/ready`         | `GET`  | Readiness check. Confirms storage health.                   |
| `/metrics`       | `GET`  | Prometheus metrics.                                         |
| `/events/health` | `GET`  | Event subsystem status when eventing is enabled.            |
| `/events/ingest` | `POST` | Accept externally produced event envelopes. Requires a bearer token by default (see [Integrations](integrations.md#event-ingest-authentication)). |

Example readiness response:

```json
{
  "status": "ready",
  "checks": {
    "database": "ok"
  }
}
```

## OpenAPI is the reference for payload shapes

The fastest way to confirm request and response formats is to use the generated API docs:

- browser: `http://localhost:8080/swagger-ui`
- JSON: `http://localhost:8080/api-docs/openapi.json`

That JSON is generated from code and should be treated as the canonical API contract.

## What belongs where

Use these rules to stay sane:

- use the admin UI and admin JSON endpoints for client and key management
- use `/oauth/*` for OAuth client flows
- use `/health`, `/ready`, `/metrics`, and `/events/health` for operations and monitoring
- use Swagger / OpenAPI for exact request-body and response schema details

## Related pages

- [OAuth & OIDC](oauth2-oidc.md)
- [Integrations](integrations.md)
- [Observability](../operations/observability.md)
- [Runbooks](../operations/runbooks.md)
