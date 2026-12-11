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
version. That workflow is being rewritten in the next release ticket; until
then, do not dispatch it as a substitute for phase 1.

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
guard, and the static `ci.yml`/`release-pr.yml` audit. It runs unconditionally
in the `security` job of `ci.yml`.
