# Release flow (PR-gated, no admin bypass)

Releases have two separate owner-dispatched phases. Neither phase writes to
protected `main` from a workflow, uses a PAT, or bypasses a branch rule.

## Phase 1 — version bump PR (`release-pr.yml`)

Dispatch `.github/workflows/release-pr.yml` with:

- `version`: `X.Y.Z` (optional `-pre`; a leading `v` is normalized).
- `dry_run`: `true` by default. It validates the input, bumps the version and
  changelog and prints the diff to the job summary. Nothing is pushed.

With `dry_run: false` the job:

1. checks out the default branch and refuses an existing `vX.Y.Z` tag;
2. bumps the root `rust_oauth2_server` version in `Cargo.toml`, refreshes the
   workspace members' own lock entries with `cargo update --workspace`, and
   verifies that the only `Cargo.lock` change is that package's `version` line;
3. promotes `## [Unreleased]` to `## [X.Y.Z] — YYYY-MM-DD` while opening a fresh
   empty `## [Unreleased]` section;
4. creates and pushes **only** `release/vX.Y.Z`, opens a PR to the default
   branch, and dispatches `ci.yml` on that exact head.

`GITHUB_TOKEN`-created PRs do not start `pull_request` workflows. The explicit
`ci.yml` dispatch is therefore required: on `workflow_dispatch`, `changes`
reports `code=true`, the full checks/security/conformance pipeline runs, and
the `docker`, `docker-publish`, `docs-build` and `docs` jobs stay skipped
(they require a `push` event). The two ruleset-required checks,
`Checks (fmt, clippy, test)` and `Security (audit, deny, vet)`, report on that
head just as they do for a normal PR.

Merge the PR only through the normal path: green required checks, independent
review on the exact head, and the owner's exact-head approval.

## Phase 2 — tag and publish (`release.yml`)

After the bump PR has merged, the owner dispatches `release.yml` with the same
`version` and optionally the exact merged commit `sha` (default: current
`main` HEAD). The workflow never writes to `main` and uses only `GITHUB_TOKEN`.

It runs four jobs:

1. **`verify`** (`contents: read`) fails closed unless the root `Cargo.toml`
   version at that SHA equals the requested version, the tag `vX.Y.Z` and
   GitHub Release do not exist, both required checks
   (`Security (audit, deny, vet)` and `Checks (fmt, clippy, test)`) report
   `success` on that exact SHA, and `CHANGELOG.md` has a `## [X.Y.Z]`
   section. It outputs the verified `sha`, `sha_short`, `version` and `tag`.
2. **`build-binaries`** (`contents: read`, no secrets) checks out the verified
   SHA and compiles the amd64/arm64 variants with
   `build_release_binaries.sh --include-mongo-variants`.
3. **`publish`** (`packages: write`, no compilation) assembles the images from
   the prebuilt binaries with `Dockerfile.prebuilt`, publishes GHCR (and Docker
   Hub when `DOCKER_USERNAME`/`DOCKER_TOKEN` are configured), validates each
   multi-arch manifest with `validate_multiarch_manifest.sh`, and captures the
   digest of every versioned image ref.
4. **`release`** (`contents: write`) builds release notes from the CHANGELOG
   section plus an Artifacts table (image refs with `@sha256:` digests, source
   SHA, workflow-run link) and calls `gh release create vX.Y.Z --target <sha>`
   — the annotated tag is created server-side, never pushed from a job. It
   reads back both `gh release view` and `git ls-remote --tags` into the job
   summary.

Because the build jobs take roughly an hour, the `release` job re-checks the
tag immediately before creation: a `git ls-remote --exit-code --tags` lookup
and a `gh release view` both fail the job if someone created `vX.Y.Z` by hand
during the build window (in that case `gh release create --target` silently
attaches to the existing tag and ignores `--target`). After creation, the job
fails closed unless `gh release view --json targetCommitish` and the peeled
commit from `git ls-remote` (the `^{}` entry of an annotated tag) both equal
the verified SHA. The read-back summary retains both outputs for audit.

Tags created with `GITHUB_TOKEN` do not trigger the `ci.yml` tag-push
`docker-publish` path, so there is no duplicate publish. Do not dispatch this
workflow until phase 1's release PR has merged with green checks.

### Verify a published image

```sh
docker buildx imagetools inspect ghcr.io/ianlintner/oauth2-server:1.2.0
```

The output must list both `linux/amd64` and `linux/arm64` and its manifest
digest must match the digest in the GitHub Release's Artifacts table.

## Manual fallback

If Actions cannot create the PR (for example, the repository setting is
disabled), run the same preparation locally against a clean checkout of the
default branch:

```sh
python3 scripts/prepare_release.py prepare \
  --repo . --version 1.2.0 --date "$(date -u +%F)" --local
git diff -- Cargo.toml Cargo.lock CHANGELOG.md
```

Then create a branch, commit those three files and open the PR with the
IkitClaw App. App-authored PRs trigger `pull_request` workflows normally, so
no manual CI dispatch is needed in that path. Never push the bump directly to
`main`, and never use a PAT or admin bypass to get around the ruleset.

## Guards

`python3 scripts/test_release_prep.py` covers version validation (including
non-advancing versions and existing tags), changelog promotion, the lock-diff
guard, and the static `ci.yml`/`release-pr.yml` audit.
`python3 scripts/test_release_verify.py` covers the exact-SHA check gates
(missing/failure/neutral/wrong-SHA/success), version-at-SHA mismatch, existing
tag/release, missing changelog section, non-ancestor SHA, notes generation
including the artifacts table and digest validation, the static
`release.yml` no-bypass audit, and the static `release.yml` tag-SHA guard
audit (pre-create re-check, post-create `targetCommitish`/peeled-commit
assertion). Both run unconditionally in the `security` job
of `ci.yml`.
