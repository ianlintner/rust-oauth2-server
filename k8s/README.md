# Kubernetes Deployment

This directory contains Kubernetes manifests for deploying the OAuth2 Server
using Kustomize.

!!! note "Not the production deployment of roauth2"
    `https://roauth2.cat-herding.net` runs the Python port on Azure Container
    Apps behind Azure Front Door; the former AKS deployment of this Rust
    server is decommissioned. The `k8s/` tree is for kind e2e runs and
    self-hosted clusters, and nothing here is auto-synced by Flux or Argo.

## Directory Structure

```text
k8s/
├── base/                      # Base Kubernetes resources
│   ├── namespace.yaml         # Namespace `oauth2-server` (referenced by no kustomization; apply manually for a custom namespace)
│   ├── configmap.yaml         # Configuration settings
│   ├── secret.yaml            # Sensitive data (JWT secret, DB credentials)
│   ├── deployment.yaml        # OAuth2 server deployment
│   ├── service.yaml           # OAuth2 server service
│   ├── service-nodeport.yaml  # NodePort service variant
│   ├── ingress.yaml           # Ingress configuration
│   ├── hpa.yaml               # Horizontal Pod Autoscaler
│   ├── rbac.yaml              # Role-Based Access Control
│   └── kustomization.yaml     # Kustomize base configuration
├── components/                # Optional production building blocks
│   ├── distributed-ha/        # PodDisruptionBudget
│   ├── redis/                 # Redis for shared rate limiting / L2 cache
│   ├── observability/         # Prometheus, Grafana, Jaeger, OTEL collector
│   └── resource-server/       # Example protected resource server
└── overlays/                  # Environment-specific overlays
    ├── dev/                   # Development environment
    ├── staging/               # Staging environment
    ├── production/            # Base production environment (CSI secret provider)
    ├── production-distributed/ # Distributed production profile
    └── e2e-kind*/             # KIND e2e overlays used by scripts/e2e_kind*.sh
```

There is no bundled Postgres StatefulSet, PVC or Flyway Job in `k8s/base`; the
only Flyway job is the one the e2e scripts deploy, and the deployment expects
`OAUTH2_DATABASE_URL` to point at a database you provision yourself.

## Prerequisites

- Kubernetes cluster (v1.24+)
- kubectl CLI tool
- kustomize (v4.5.7+ or kubectl with built-in kustomize)
- Ingress controller (e.g., nginx-ingress)
- cert-manager (for TLS certificates)
- Storage class for persistent volumes

## Quick Start

### 1. Install Required Tools

```bash
# Install kubectl
# See: https://kubernetes.io/docs/tasks/tools/

# Install kustomize (optional, kubectl has it built-in)
curl -s "https://raw.githubusercontent.com/kubernetes-sigs/kustomize/master/hack/install_kustomize.sh" | bash
```

### 2. Configure Secrets

Edit `base/secret.yaml` with your production values:

```bash
# Generate a secure JWT secret (32+ characters)
openssl rand -base64 32

# Update secret.yaml with your values
kubectl create secret generic oauth2-server-secret \
  --from-literal=OAUTH2_JWT_SECRET='your-secure-jwt-secret' \
  --from-literal=POSTGRES_USER='oauth2_user' \
  --from-literal=POSTGRES_PASSWORD='your-secure-password' \
  --from-literal=POSTGRES_DB='oauth2' \
  --dry-run=client -o yaml > base/secret.yaml
```

### 3. Deploy to Development

```bash
# Choose a namespace (override as needed)
export NAMESPACE=oauth2-server-dev

# Create namespace (required)
kubectl create namespace "${NAMESPACE}" --dry-run=client -o yaml \
  | kubectl apply -f -

# Apply development overlay into that namespace
kubectl apply -k overlays/dev -n "${NAMESPACE}"

# Verify deployment
kubectl get all -n "${NAMESPACE}"

# Check logs
kubectl logs -f deployment/dev-oauth2-server -n "${NAMESPACE}"
```

### 4. Deploy to Staging

```bash
export NAMESPACE=oauth2-server-staging
kubectl create namespace "${NAMESPACE}" --dry-run=client -o yaml \
  | kubectl apply -f -
kubectl apply -k overlays/staging -n "${NAMESPACE}"
kubectl get all -n "${NAMESPACE}"
```

### 5. Deploy to Production

```bash
export NAMESPACE=oauth2-server
kubectl create namespace "${NAMESPACE}" --dry-run=client -o yaml \
  | kubectl apply -f -
kubectl apply -k overlays/production -n "${NAMESPACE}"
kubectl get all -n "${NAMESPACE}"
```

## Configuration

### Environment Variables

Edit `base/configmap.yaml` to modify configuration:

```yaml
data:
  OAUTH2_SERVER_HOST: "0.0.0.0"
  OAUTH2_SERVER_PORT: "8080"
  OAUTH2_DATABASE_URL: "postgresql://oauth2_user:oauth2_password@postgres:5432/oauth2"
  RUST_LOG: "info"
```

### Ingress Configuration

Edit `base/ingress.yaml` to configure your domain:

```yaml
spec:
  tls:
    - hosts:
        - oauth.your-domain.com # Change this
      secretName: oauth2-server-tls
  rules:
    - host: oauth.your-domain.com # Change this
```

### Resource Limits

Adjust resource requests and limits in `base/deployment.yaml`:

```yaml
resources:
  requests:
    memory: "256Mi"
    cpu: "250m"
  limits:
    memory: "512Mi"
    cpu: "500m"
```

### Horizontal Pod Autoscaling

Configure autoscaling in `base/hpa.yaml`:

```yaml
spec:
  minReplicas: 2
  maxReplicas: 10
  metrics:
    - type: Resource
      resource:
        name: cpu
        target:
          type: Utilization
          averageUtilization: 70
```

## Database

This repo does not bundle a PostgreSQL StatefulSet. Point `OAUTH2_DATABASE_URL`
at a database you provision (managed Postgres, your own operator, or the KIND
e2e stack).

### Migrations

Flyway migrations live in `migrations/sql/` (`V1`–`V32`). Apply them with
`./scripts/migrate.sh` against `OAUTH2_DATABASE_URL` (it reads `flyway.conf`),
or your own Flyway Job (the e2e scripts create one on the fly; `k8s/base` does
not ship one):

```bash
# No bundled Job: create one from flyway/flyway (or run scripts/migrate.sh)
kubectl logs job/flyway-migration -n oauth2-server
```

The example backup/restore/psql commands below assume a pod named `postgres-0`
in the namespace; adjust the host to your own database.

```bash
kubectl exec -n oauth2-server postgres-0 -- pg_dump -U oauth2_user oauth2 > backup.sql
kubectl exec -i -n oauth2-server postgres-0 -- psql -U oauth2_user oauth2 < backup.sql
kubectl exec -it -n oauth2-server postgres-0 -- psql -U oauth2_user -d oauth2
```

## Monitoring

### Health Checks

```bash
# Check health endpoint
kubectl exec -n oauth2-server deployment/oauth2-server -- \
  wget -q -O- http://localhost:8080/health

# Check readiness
kubectl exec -n oauth2-server deployment/oauth2-server -- \
  wget -q -O- http://localhost:8080/ready
```

### Metrics

Access Prometheus metrics:

```bash
kubectl port-forward -n oauth2-server \
  deployment/oauth2-server 8080:8080

# Access metrics at http://localhost:8080/metrics
```

### Logs

```bash
# View server logs
kubectl logs -f deployment/oauth2-server -n oauth2-server

# View all pod logs
kubectl logs -f -l app=oauth2-server -n oauth2-server

# View previous pod logs
kubectl logs -p deployment/oauth2-server -n oauth2-server
```

## Scaling

### Manual Scaling

```bash
# Scale replicas
kubectl scale deployment oauth2-server --replicas=5 -n oauth2-server

# Verify scaling
kubectl get deployment oauth2-server -n oauth2-server
```

### Horizontal Pod Autoscaler

The HPA automatically scales based on CPU and memory usage:

```bash
# Check HPA status
kubectl get hpa -n oauth2-server

# Describe HPA
kubectl describe hpa oauth2-server -n oauth2-server
```

### Distributed HA / regional shards

For clustered production deployments, use:

```bash
kubectl apply -k overlays/production-distributed -n oauth2-server
```

This profile adds:

- `components/distributed-ha` for a PodDisruptionBudget
- `components/redis` for shared rate limiting + Redis L2 cache wiring

There is no `components/pgbouncer` or `components/postgres-tuning` in this
repo; pool and tune the database outside the cluster.

Build the image with the distributed runtime feature bundle first:

```bash
cargo build --release --features distributed
```

If you need credentialed read-replica or Redis URLs, place
`OAUTH2_DATABASE_READ_URL` and `OAUTH2_CACHE_REDIS_URL` in
`base/secret.yaml` (or your external secret manager). The deployment now
loads optional keys from both the ConfigMap and Secret via `envFrom`.

See `docs/operations/deployment.md` for the operator-facing distributed-runtime summary. This README remains the deeper manifest-level guide.

## Troubleshooting

### Pod Not Starting

```bash
# Check pod status
kubectl get pods -n oauth2-server

# Describe pod for events
kubectl describe pod <pod-name> -n oauth2-server

# Check logs
kubectl logs <pod-name> -n oauth2-server
```

### Database Connection Issues

```bash
# Test database connectivity
kubectl run -it --rm debug --image=postgres:15-alpine \
  --restart=Never -n oauth2-server -- \
  psql -h postgres -U oauth2_user -d oauth2

# Check database pod status
kubectl get pod postgres-0 -n oauth2-server
kubectl logs postgres-0 -n oauth2-server
```

### Ingress Issues

```bash
# Check ingress status
kubectl get ingress -n oauth2-server
kubectl describe ingress oauth2-server -n oauth2-server

# Check ingress controller logs
kubectl logs -n ingress-nginx deployment/ingress-nginx-controller
```

### Certificate Issues

```bash
# Check certificate status (if using cert-manager)
kubectl get certificate -n oauth2-server
kubectl describe certificate oauth2-server-tls -n oauth2-server

# Check cert-manager logs
kubectl logs -n cert-manager deployment/cert-manager
```

## Updating

### Update Configuration

```bash
# Edit configmap
kubectl edit configmap oauth2-server-config -n oauth2-server

# Restart pods to apply changes
kubectl rollout restart deployment/oauth2-server -n oauth2-server
```

### Update Application

```bash
# Update image tag in kustomization.yaml
# Then apply
kubectl apply -k overlays/production

# Or use kubectl set image
kubectl set image deployment/oauth2-server \
  oauth2-server=oauth2-server:v1.1.0 \
  -n oauth2-server

# Check rollout status
kubectl rollout status deployment/oauth2-server -n oauth2-server
```

### Rollback

```bash
# View rollout history
kubectl rollout history deployment/oauth2-server -n oauth2-server

# Rollback to previous version
kubectl rollout undo deployment/oauth2-server -n oauth2-server

# Rollback to specific revision
kubectl rollout undo deployment/oauth2-server --to-revision=2 \
  -n oauth2-server
```

## Cleanup

### Delete Development Environment

```bash
kubectl delete -k overlays/dev
```

### Delete Staging Environment

```bash
kubectl delete -k overlays/staging
```

### Delete Production Environment

```bash
# Be careful with production!
kubectl delete -k overlays/production
```

### Delete Everything

```bash
kubectl delete namespace oauth2-server
kubectl delete namespace oauth2-server-dev
kubectl delete namespace oauth2-server-staging
```

## Security Best Practices

1. **Secrets Management**
   - Never commit real secrets to version control
   - Use external secret management (e.g., HashiCorp Vault, AWS Secrets Manager)
   - Rotate secrets regularly

2. **Network Policies**
   - Implement network policies to restrict pod-to-pod communication
   - Only allow necessary ingress/egress traffic

3. **RBAC**
   - Follow principle of least privilege
   - Use service accounts with minimal permissions

4. **TLS**
   - Always use TLS in production
   - Configure cert-manager for automatic certificate renewal

5. **Image Security**
   - Use specific image tags, not `latest`
   - Scan images for vulnerabilities
   - Use private registry for production

## Production Checklist

- [ ] Update secret.yaml with secure values
- [ ] Configure ingress with your domain
- [ ] Set up TLS certificates
- [ ] Configure resource limits appropriately
- [ ] Set up monitoring and alerting
- [ ] Configure backup strategy for database
- [ ] Test disaster recovery procedures
- [ ] Set up log aggregation
- [ ] Configure network policies
- [ ] Review and harden RBAC policies
- [ ] Set up external secrets management
- [ ] Configure database replication (if needed)
- [ ] Test autoscaling behavior
- [ ] Document runbooks for common operations

## References

- [Kubernetes Documentation](https://kubernetes.io/docs/)
- [Kustomize Documentation](https://kustomize.io/)
- [OAuth2 Server Documentation](../docs/)
- [cert-manager Documentation](https://cert-manager.io/docs/)
