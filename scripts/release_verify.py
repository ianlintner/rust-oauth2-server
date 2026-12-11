#!/usr/bin/env python3
"""Fail-closed verification for the gated release workflow.

The workflow supplies version-at-SHA, tag/release state and check-run JSON.
This module performs no network calls: all external evidence is passed in so
the checks are unit-testable and deterministic.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

REQUIRED_CHECKS = (
    "Security (audit, deny, vet)",
    "Checks (fmt, clippy, test)",
)
VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")


class InvalidRelease(Exception):
    """Raised when release evidence does not satisfy every gate."""


@dataclass(frozen=True)
class Check:
    name: str
    conclusion: str
    head_sha: str
    html_url: str = ""


def normalize_version(value: str) -> str:
    version = value[1:] if value.startswith("v") else value
    if not VERSION_RE.match(version):
        raise InvalidRelease(f"invalid version format: {value!r}")
    return version


def cargo_version(text: str) -> str:
    in_package = False
    for line in text.splitlines():
        if line.strip() == "[package]":
            in_package = True
            continue
        if in_package and re.match(r"^\[[^\]]+\]", line):
            break
        if in_package:
            match = re.match(r'^version\s*=\s*"([^"]+)"', line)
            if match:
                return normalize_version(match.group(1))
    raise InvalidRelease("no [package].version in Cargo.toml")


def find_check_conclusions(pages: list[dict], sha: str) -> dict[str, Check]:
    """Return one success Check per required context, on the exact SHA only.

    ``pages`` are paginated GitHub ``/commits/{sha}/check-runs`` responses. A
    stale successful check on a later page is not evidence for this SHA.
    Reject a required context with any non-success conclusion on this SHA,
    even when a later run also succeeded.
    """
    if not SHA_RE.match(sha):
        raise InvalidRelease(f"invalid SHA: {sha!r}")
    found: dict[str, Check] = {}
    for page in pages:
        for item in page.get("check_runs", []):
            name = item.get("name")
            if name not in REQUIRED_CHECKS:
                continue
            head_sha = item.get("head_sha", "")
            if head_sha != sha:
                raise InvalidRelease(
                    f"required check {name!r} reported unexpected head_sha {head_sha!r}"
                )
            conclusion = item.get("conclusion")
            if conclusion != "success":
                raise InvalidRelease(
                    f"required check {name!r} has conclusion {conclusion!r} on {sha}"
                )
            found[name] = Check(
                name=name,
                conclusion=conclusion,
                head_sha=head_sha,
                html_url=item.get("html_url", ""),
            )
    missing = [name for name in REQUIRED_CHECKS if name not in found]
    if missing:
        raise InvalidRelease(f"missing required check(s): {', '.join(missing)}")
    return found


def verify_release(
    *,
    repo: str,
    version: str,
    sha: str | None,
    cargo: str,
    changelog: str,
    tag_refs: tuple[str, ...],
    release_exists: bool,
    check_pages: list[dict],
    ancestor: bool,
) -> dict[str, str]:
    """Fail unless every D4 gate is satisfied; return workflow outputs."""
    normalized = normalize_version(version)
    if not SHA_RE.match(sha or ""):
        raise InvalidRelease(f"invalid release SHA: {sha!r}")
    assert sha is not None
    if not ancestor:
        raise InvalidRelease(f"SHA {sha} is not an ancestor of the default branch")

    manifest_version = cargo_version(cargo)
    if manifest_version != normalized:
        raise InvalidRelease(
            f"Cargo.toml version at {sha} is {manifest_version!r}, expected {normalized!r}"
        )

    tag = f"v{normalized}"
    if tag in tag_refs or f"refs/tags/{tag}" in tag_refs:
        raise InvalidRelease(f"tag {tag} already exists")
    if release_exists:
        raise InvalidRelease(f"GitHub release {tag} already exists")

    find_check_conclusions(check_pages, sha)

    extract_changelog_section(changelog, normalized)

    return {
        "sha": sha,
        "sha_short": sha[:7],
        "version": normalized,
        "tag": tag,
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
    section = "\n".join(lines[start:end]).strip()
    if not section:
        raise InvalidRelease(f"CHANGELOG.md section {marker!r} is empty")
    return section
