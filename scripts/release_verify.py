#!/usr/bin/env python3
"""Fail-closed release gates over evidence collected by the workflow."""

from __future__ import annotations

import re
import tomllib

CI_CHECKS = (
    "Security (audit, deny, vet)",
    "Checks (fmt, clippy, test)",
    "OAuth2 conformance (claimed profiles)",
    # Unlike the step-gated checks above, this job is skipped on code=false.
    "Database Tests (postgres, mongo)",
)
SCAN_CHECKS = ("Gitleaks (blocking)",)
REQUIRED_CHECKS = CI_CHECKS + SCAN_CHECKS
VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[0-9]+)?")
SHA_RE = re.compile(r"[0-9a-f]{40}")


class InvalidRelease(Exception):
    """Raised when release evidence does not satisfy every gate."""


def normalize_version(value: str) -> str:
    version = value.removeprefix("v")
    if not VERSION_RE.fullmatch(version):
        raise InvalidRelease(f"invalid version format: {value!r}")
    return version


def cargo_version(text: str) -> str:
    version = tomllib.loads(text).get("package", {}).get("version")
    if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
        raise InvalidRelease("invalid [package].version in Cargo.toml")
    return version


def workflow_run(payload: dict, path: str, repo: str, sha: str) -> dict:
    """Expect a single result from a workflow-specific, branch/event/SHA-filtered query."""
    runs = payload.get("workflow_runs", [])
    if payload.get("total_count") != 1 or len(runs) != 1:
        raise InvalidRelease(f"expected one push run for {path} at {sha}")
    run = runs[0]
    expected = {
        "path": f".github/workflows/{path}", "head_sha": sha, "head_branch": "main",
        "event": "push", "status": "completed", "conclusion": "success",
    }
    for field, value in expected.items():
        if run.get(field) != value:
            raise InvalidRelease(f"{path}: expected {field}={value}, got {run.get(field)!r}")
    for field in ("repository", "head_repository"):
        if (run.get(field) or {}).get("full_name") != repo:
            raise InvalidRelease(f"{path}: unexpected {field}")
    for field in ("id", "check_suite_id"):
        if type(run.get(field)) is not int or run[field] <= 0:
            raise InvalidRelease(f"{path}: invalid {field}")
    return run


def find_check_conclusions(pages: list[dict], sha: str, repo: str,
                           ci_runs: dict, supply_chain_runs: dict) -> dict[str, str]:
    """Bind each required check to both its Actions run and its check suite."""
    ci = workflow_run(ci_runs, "ci.yml", repo, sha)
    scan = workflow_run(supply_chain_runs, "supply-chain-scan.yml", repo, sha)
    if ci["id"] == scan["id"] or ci["check_suite_id"] == scan["check_suite_id"]:
        raise InvalidRelease("expected distinct workflow runs and suites")
    found = {}
    for page in pages:
        for item in page.get("check_runs", []):
            name = item.get("name")
            if name not in REQUIRED_CHECKS:
                continue
            if item.get("head_sha") != sha:
                raise InvalidRelease(f"required check {name!r} reported unexpected head_sha")
            run = ci if name in CI_CHECKS else scan
            # The commit endpoint also returns scheduled, PR and manual suites.
            if (item.get("check_suite") or {}).get("id") != run["check_suite_id"]:
                continue
            prefix = f"https://github.com/{repo}/actions/runs/{run['id']}/job/"
            if ((item.get("app") or {}).get("id") != 15368
                    or not re.fullmatch(re.escape(prefix) + r"[0-9]+", item.get("details_url") or "")):
                raise InvalidRelease(f"{name!r} is not bound to {run['path']} on {sha}")
            conclusion = item.get("conclusion")
            if item.get("status") != "completed" or conclusion != "success":
                raise InvalidRelease(f"required check {name!r} has conclusion {conclusion!r} on {sha}")
            found[name] = conclusion
    missing = [name for name in REQUIRED_CHECKS if name not in found]
    if missing:
        raise InvalidRelease(f"missing required check(s): {', '.join(missing)}")
    return found


def verify_release(
    *, repo: str, version: str, sha: str, cargo: str, changelog: str,
    tag_mode: str, tag_sha: str, release_state: str, dry_run: bool,
    ci_runs: dict, supply_chain_runs: dict, check_pages: list[dict], ancestor: bool,
) -> dict[str, str]:
    normalized = normalize_version(version)
    if not SHA_RE.fullmatch(sha or ""):
        raise InvalidRelease(f"invalid release SHA: {sha!r}")
    if not ancestor:
        raise InvalidRelease(f"SHA {sha} is not an ancestor of the default branch")
    manifest_version = cargo_version(cargo)
    if manifest_version != normalized:
        raise InvalidRelease(
            f"Cargo.toml version at {sha} is {manifest_version!r}, expected {normalized!r}"
        )
    tag = f"v{normalized}"
    if release_state not in ("absent", "exists"):
        raise InvalidRelease(f"unknown GitHub release state for {tag}")
    if not dry_run:
        if tag_mode != "existing" or tag_sha != sha:
            raise InvalidRelease(f"tag {tag} must already resolve to {sha}")
        if release_state != "absent":
            raise InvalidRelease(f"GitHub release {tag} already exists")

    find_check_conclusions(check_pages, sha, repo, ci_runs, supply_chain_runs)
    try:
        extract_changelog_section(changelog, normalized)
    except InvalidRelease:
        if not dry_run:
            raise
        extract_changelog_section(changelog, "Unreleased")
    return {
        "sha": sha,
        "sha_short": sha[:7],
        "version": normalized,
        "tag": tag,
        "dry_run": str(dry_run).lower(),
        "prerelease": str("-rc." in normalized).lower(),
    }


def extract_changelog_section(changelog: str, version: str) -> str:
    """Return the ``## [version]`` section, excluding later sections."""
    lines = changelog.splitlines()
    marker = f"## [{version}]"
    try:
        start = next(
            i
            for i, line in enumerate(lines)
            if line.strip() == marker or line.strip().startswith(marker + " ")
        )
    except StopIteration:
        raise InvalidRelease(f"CHANGELOG.md has no section {marker!r}") from None
    end = next(
        (i for i in range(start + 1, len(lines)) if lines[i].startswith("## [")),
        len(lines),
    )
    if not any(line.strip() for line in lines[start + 1:end]):
        raise InvalidRelease(f"CHANGELOG.md section {marker!r} is empty")
    return "\n".join(lines[start:end]).strip()
