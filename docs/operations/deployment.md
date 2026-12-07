# Deployment

## For AI Agents

> **Prompt:** "Deploy rust-oauth2-server to Kubernetes using the production overlay with PostgreSQL backend and proper secrets configuration"

**Common deployment tasks:**

| Task | Prompt Example |
|------|----------------|
| Local development | "Run the OAuth2 server locally with all dependencies using Docker Compose" |
| Kubernetes dev | "Deploy to Kubernetes dev environment with the dev overlay" |
| Kubernetes production | "Deploy to production Kubernetes with the production overlay, including proper secrets and PostgreSQL" |
| Distributed setup | "Deploy with distributed profile (Redis cache, rate limiting, event bus)" |
| Docker only | "Build and run the OAuth2 server as a Docker container with environment configuration" |

**Key files for deployment:**
- `k8s/overlays/production` - Production Kubernetes manifests (default template image; set your registry image via the overlay's `images:` block)
- `k8s/overlays/production-distributed` - HA distributed setup (multi-replica + Redis)
- `docker-compose.yml` - Local multi-service setup
- `.env.example` - Environment variable reference

---

This page is intentionally opinionated: start with the smallest thing that works, then scale up only when you need to.

!!! info "Where this server runs"
This repository's manifests are generic deployment building blocks. The live
production issuer `https://roauth2.cat-herding.net` runs the Python port
([`python-oauth2-server`](https://github.com/ianlintner/python-oauth2-server))
on Azure Container Apps behind Azure Front Door; the older AKS/Istio
deployment of this Rust server is decommissioned.

## Pick a runtime path

| Goal                                             | Recommended path                                                 |
| ------------------------------------------------ | ---------------------------------------------------------------- |
| Run locally with the fewest moving parts         | `cargo run` + SQLite                                             |
| Run locally with Postgres and the full app stack | `docker compose up -d`                                           |
| Run a packaged image without compiling           | Docker Hub image                                                 |
| Deploy to Kubernetes                             | `k8s/overlays/*` with Kustomize                                  |
| Run the clustered profile                        | `k8s/overlays/production-distributed` + `--features distributed` |

## Local development

Fastest path:

```bash
cp .env.example .env
# edit OAUTH2_JWT_SECRET, OAUTH2_SESSION_KEY, and OAUTH2_SEED_PASSWORD
cargo run
```

That default path uses SQLite. The SQLx storage layer will initialize the required tables at startup.

If you want the full local stack instead:

```bash
docker compose up -d
```

Useful local URLs:

- app: `http://localhost:8080`
- login: `http://localhost:8080/auth/login`
- admin: `http://localhost:8080/admin`
- Swagger UI: `http://localhost:8080/swagger-ui`
- metrics: `http://localhost:8080/metrics`

## Docker image paths

Build locally:

```bash
docker build -t rust-oauth2-server:local .
```

Run locally:

```bash
docker run --rm -p 8080:8080 --env-file .env rust-oauth2-server:local
```

If you want a prebuilt image instead of compiling, use the published image documented in `DOCKERHUB.md`.

Repo-local deep guide: [DOCKERHUB.md](https://github.com/ianlintner/rust-oauth2-server/blob/main/DOCKERHUB.md)

## Kubernetes

The Kubernetes manifests live under `k8s/` and are organized as:

- `k8s/base/` for shared resources
- `k8s/components/` for optional building blocks
- `k8s/overlays/` for environment-specific deployments

Standard overlays:

- `k8s/overlays/dev`
- `k8s/overlays/staging`
- `k8s/overlays/production`
- `k8s/overlays/production-distributed`
- `k8s/overlays/e2e-kind`, `e2e-kind-extended`, `e2e-kind-observability` (CI / local kind)

Deploy an overlay. The `k8s/base` kustomization does **not** include
`namespace.yaml` and the overlays do not set a `namespace:`, so create the
namespace and pass `-n` explicitly or the objects land in the context's default
namespace:

```bash
kubectl create namespace oauth2-server --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -k k8s/overlays/production -n oauth2-server
```

For the full manifest-level guide, use [the Kubernetes README](https://github.com/ianlintner/rust-oauth2-server/blob/main/k8s/README.md).

!!! note
This repo ships Kustomize overlays and raw manifests. It does **not** currently ship Helm charts.

## Distributed profile

The distributed runtime is opt-in at build time.

Build the binary or image with:

```bash
cargo build --release --features distributed
```

That convenience feature enables:

- `redis-cache`
- `redis-rate-limit`
- `events-redis`

The matching Kustomize profile is `k8s/overlays/production-distributed`, which layers in:

- `components/distributed-ha`
- `components/redis`

There is no `components/pgbouncer` or `components/postgres-tuning` in this
repo; pool/size the database outside the cluster or add your own manifests.

## Production checklist

Before you call a deployment production-ready, confirm:

- `OAUTH2_JWT_SECRET` is strong and not the default
- `OAUTH2_SESSION_KEY` is set to a persistent 64-byte hex key
- `OAUTH2_SEED_PASSWORD` is set and not `changeme` (the server aborts at startup otherwise unless `OAUTH2_ALLOW_INSECURE_DEFAULTS=1`)
- `OAUTH2_SERVER_PUBLIC_BASE_URL` matches the externally visible URL
- `OAUTH2_ALLOWED_ORIGINS` is explicitly set if browsers call the server cross-origin
- database backups and rollback steps are documented
- `/health`, `/ready`, `/metrics`, and `/events/health` are monitored
- OpenTelemetry export is wired if you care about traces

## Client record cache

Client records are cached in memory for up to 300 seconds (and in Redis, when
the `redis-cache` feature is enabled). Admin changes to a client (edit,
enable/disable, secret rotation, delete) invalidate the cache on the server
process that handled the request and remove the Redis entry. Other replicas
keep their own in-memory copy until it expires, so a client change can take up
to 300 seconds to reach every replica.

## When to use Flyway

- for Postgres and packaged deployments, apply `migrations/sql/` with Flyway
  (`./scripts/migrate.sh`, the KIND e2e Flyway job, or your own Flyway run)
  — the versioned migrations are `V1`–`V32`; production databases should
  **not** run `V5__insert_default_data.sql` (see the note below)
- for the default local SQLite path, startup initialization is usually enough to get moving quickly

## Seeded default data (V5)

The `V5__insert_default_data.sql` migration seeds a well-known default client
(columns `client_id`, `client_secret`, …) whose secret is the literal
`INSECURE_DEFAULT_SECRET_REGENERATE_FOR_PRODUCTION`. It is an INSERT
`ON CONFLICT (id) DO NOTHING` against a fixed id, so re-running is safe.
Production Postgres databases should skip it (run Flyway with `-target=4`,
then `V6`+) or rotate/delete the default client immediately after migrating.
The migration's own header documents the `-target=V4` procedure.

## Related pages

- [Quickstart](../getting-started/quickstart.md)
- [Configuration](../getting-started/configuration.md)
- [Observability](observability.md)
- [Runbooks](runbooks.md)
