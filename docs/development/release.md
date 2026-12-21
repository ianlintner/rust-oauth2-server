# Rust release runbook

Release preparation, rehearsal and publication are separate operations. Merging a
PR does not publish. Only the owner creates the release tag, after approval of
the exact commit. This workflow does not publish to crates.io.

## Prepare a candidate

1. Review the [Unreleased changes](https://github.com/ianlintner/rust-oauth2-server/blob/main/CHANGELOG.md), migration impact and
   [security policy](https://github.com/ianlintner/rust-oauth2-server/blob/main/SECURITY.md). Choose `X.Y.Z` or `X.Y.Z-rc.N`.
2. Run `release-pr.yml` from `main` with the version and `dry_run=true`
   (default). Inspect the proposed diff. With `dry_run=false` it refuses an
   existing tag, updates the root `rust_oauth2_server` version, refreshes the
   workspace lockfile and promotes the changelog section. Reject unrelated
   dependency changes. This creates a `release/v…` PR, not a release.
3. Check the CI dispatch for the preparation branch: a PR created with
   `GITHUB_TOKEN` does not itself trigger normal PR workflows. Require the
   repository checks, independent review and owner approval on the exact head.
4. After merge, record the **main push SHA**, not the PR head. Wait for both
   `ci.yml` and `supply-chain-scan.yml` on that commit. Security (audit,
   deny, vet), Checks (fmt, clippy, test), OAuth2 conformance (claimed
   profiles), Database Tests (postgres, mongo) and Gitleaks (blocking) must
   succeed. The database job proves CI took the code path: a docs-only push
   can report green checks while skipping Rust, audit and conformance steps.
   Such a push is ineligible, even for rehearsal. PR checks, dispatches and
   scheduled scans on the same SHA neither qualify nor invalidate a push.

## Rehearse without publishing

An authorized operator can also rehearse an unreleased `main` commit before
preparation. Select **Release → Run workflow → main**, or run:

```sh
gh workflow run release.yml --ref main
gh run list --workflow release.yml --event workflow_dispatch --limit 5
gh run view "$RUN_ID" --json headSha,event,conclusion,jobs
```

Confirm `headSha` is the intended commit. Dispatch always means `dry_run=true`;
it can use `[Unreleased]` and does not require a new tag or unused version.
Both main-push workflows and all five checks still apply. Only `verify`, `build-binaries`
and `publish-dry-run` should run. Confirm **both `publish` and `release` are
skipped**, no environment approvals requested and no registry, release, tag
or attestation writes. Save the run URL, SHA and job outcomes as evidence.

Inspect the `release-binaries-*` artifacts for three Linux variants per
architecture (amd64 and arm64), checksums and SPDX inventories. The
`rehearsal-*` artifacts contain SPDX documents from the non-pushing
multi-platform image builds. Actions artifacts are temporary, not releases.
A failed rehearsal is a stop signal: fix on a reviewed PR and repeat.

## Owner-only publication

Before tagging, the owner must protect `v*` tags against unauthorized creation,
changes and deletion, and configure required reviewers and tag restrictions on
the `release` environment. Referencing an environment in YAML alone does not
configure protection. Confirm GHCR package access and, if publishing to Docker
Hub, both `DOCKER_USERNAME` and `DOCKER_TOKEN`. Never put tokens in a tag or log.

After explicit release authorization, the owner creates and pushes one new
`v<version>` tag at the rehearsed, approved main commit. Check the peeled tag
commit, root package version and matching nonempty versioned changelog section.
An existing GitHub Release or an inconclusive lookup blocks publication. Do not
move or reuse a tag. `ci.yml` has no independent tag publisher.

Review the protected `publish` and `release` jobs against that SHA before
approval. Publication checks the tag again, pushes multi-architecture indexes
for the default, `-mongo` and `-mongo-only` variants, and attests their digests.
Use `ghcr.io/ianlintner/oauth2-server` or the configured Docker Hub mirror.
Release candidates (`-rc.N`) must not update any floating `latest*` tag and
must be marked prerelease, not latest. Check the release notes for immutable
image digests and the binary and SPDX checksums.

## Verify before deployment

Use a recent GitHub CLI. Set `TAG` and `SHA` to the approved tag and full
commit, and `DIGEST` to the complete `sha256:…` index digest from the notes.
Download into an empty directory. Verify the checksum list itself as well as
each file, and repeat image verification for every deployed variant/registry.

```sh
set -eu
repo=ianlintner/rust-oauth2-server
workflow="$repo/.github/workflows/release.yml"
gh release download "$TAG" --repo "$repo"
for asset in SHA256SUMS.txt rust_oauth2_server* *.spdx.json; do
  gh attestation verify "$asset" --repo "$repo" \
    --signer-workflow "$workflow" --source-digest "$SHA"
done
sha256sum -c SHA256SUMS.txt
image="ghcr.io/ianlintner/oauth2-server@$DIGEST"
gh attestation verify "oci://$image" --repo "$repo" \
  --signer-workflow "$workflow" --source-digest "$SHA"
docker buildx imagetools inspect "$image"
```

Expect six Linux binaries, two binary inventories and six image inventories,
plus `SHA256SUMS.txt`. Confirm both `linux/amd64` and `linux/arm64`. Verify
SPDX content against the selected build and review dependencies; provenance
establishes origin, not absence of vulnerabilities. Deploy by digest.

## Upgrade and rollback

- Rehearse a restore first. Drain traffic and stop all writers. Snapshot the
  database, configuration, keys and current image digest as a single recovery
  point. Follow the [deployment guide](../operations/deployment.md) for the
  backend: apply PostgreSQL migrations in order without demo data; check the
  SQLite or MongoDB startup migration ledger on a restored copy. Do not mix
  old and new writers during a storage-format change.
- For the v1.1.0 upgrade, follow the [credential cutover](../security/at-rest-hardening.md)
  before serving traffic. Run `scripts/at_rest_cutover.sql` (SQLite/PostgreSQL)
  or `scripts/at_rest_cutover.mongo.js` (MongoDB) against the intended database.
  Rotate confidential client secrets and reissue grants. Preserve `jwt.secret`
  for sealed credentials. Database cleanup does not revoke stateless JWTs;
  plan expiry, key rotation or denylisting separately.
- Check migrations, discovery, authorization, token exchange, refresh and
  revocation on a canary. On failure, stop new writers and restore the entire
  recovery point before routing traffic to the previous digest. Reconcile
  revocations since backup; newly issued credentials may be lost and restored
  credentials may regain validity. Never assume a binary downgrade undoes a
  schema change.
- If publication fails partway, record pushed digests and check for a draft
  or public release before any retry. Keep deployments on the known-good
  digest. Escalate partial publication to the owner; do not retag, overwrite
  assets or bypass an environment gate to make a rerun succeed.
