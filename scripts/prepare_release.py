#!/usr/bin/env python3
"""Helpers for the PR-gated release version bump (no direct pushes to main)."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$")
ROOT_PACKAGE = "rust_oauth2_server"
BUMP_SCRIPT = (
    Path(__file__).resolve().parent.parent / ".github" / "scripts" / "bump_cargo_version.py"
)


class InvalidRelease(Exception):
    """Raised when a release input or resulting diff is not acceptable."""


def normalize_version(value: str) -> str:
    version = value[1:] if value.startswith("v") else value
    if not VERSION_RE.match(version):
        raise InvalidRelease(f"invalid version format: {value!r}")
    return version


def _prerelease_key(pre: str) -> tuple:
    """SemVer precedence: numeric identifiers sort numerically, below text."""
    return tuple(
        (0, int(part), "") if part.isdigit() else (1, 0, part)
        for part in pre.split(".")
    )


def _version_key(version: str) -> tuple[int, int, int, int, tuple]:
    """Comparable key: a release sorts after its own prereleases."""
    core, _, pre = version.partition("-")
    a, b, c = (int(part) for part in core.split("."))
    return a, b, c, 0 if pre else 1, _prerelease_key(pre) if pre else ()


def validate_version(value: str, current: str, tag_exists) -> str:
    """Return normalized version; reject non-advancing versions or taken tags."""
    version = normalize_version(value)
    current = normalize_version(current)
    if _version_key(version) <= _version_key(current):
        raise InvalidRelease(f"version {version} is not greater than current {current}")
    tag = f"v{version}"
    if tag_exists(tag):
        raise InvalidRelease(f"tag {tag} already exists")
    return version


def promote_changelog(text: str, version: str, date: str) -> str:
    """Move [Unreleased] content under a dated version, then re-open it."""
    marker = "## [Unreleased]"
    if text.count(marker) != 1:
        raise InvalidRelease("CHANGELOG.md must contain exactly one [Unreleased]")
    released = f"## [{version}] — {date}"
    prefix = text[: text.index(marker)]
    rest = text[text.index(marker) + len(marker) :].lstrip("\n")
    return f"{prefix}{marker}\n\n{released}\n\n{rest}"


def check_lock_diff(before: str, after: str, version: str) -> None:
    """Fail unless only the root package's own version line changed."""
    old_lines = before.splitlines()
    new_lines = after.splitlines()
    if len(old_lines) != len(new_lines):
        raise InvalidRelease("Cargo.lock line count changed")
    changed = [
        (index, old, new)
        for index, (old, new) in enumerate(zip(old_lines, new_lines))
        if old != new
    ]
    for index, old, new in changed:
        if not (
            re.match(r'^version = "[^"]+"$', old)
            and new == f'version = "{version}"'
            and _root_package_at(old_lines, index) == ROOT_PACKAGE
        ):
            raise InvalidRelease(
                f"Cargo.lock changed outside {ROOT_PACKAGE} version: {old!r} -> {new!r}"
            )
    if not changed:
        raise InvalidRelease("Cargo.lock root package version was not bumped")


def _root_package_at(lines: list[str], index: int) -> str | None:
    for line in reversed(lines[:index]):
        match = re.match(r'^name = "([^"]+)"$', line)
        if match:
            return match.group(1)
    return None


def _current_version(cargo: str) -> str:
    in_package = False
    for line in cargo.splitlines():
        if line.strip() == "[package]":
            in_package = True
            continue
        if in_package and re.match(r"^\[[^\]]+\]", line):
            break
        if in_package:
            match = re.match(r'^version\s*=\s*"([^"]+)"', line)
            if match:
                return match.group(1)
    raise InvalidRelease("no [package].version in Cargo.toml")


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def local_lock_bump(before: str, version: str) -> str:
    """Update only the root package's version line for offline/local runs."""
    marker = f'name = "{ROOT_PACKAGE}"\n'
    if marker not in before:
        raise InvalidRelease("Cargo.lock has no root package entry")
    head, tail = before.split(marker, 1)
    old_line, sep, rest = tail.partition("\n")
    if not sep or not re.match(r'^version = "[^"]+"$', old_line):
        raise InvalidRelease("Cargo.lock root package has no version line")
    after = head + marker + f'version = "{version}"' + sep + rest
    check_lock_diff(before, after, version)
    return after


def prepare(repo: Path, version_arg: str, date: str) -> str:
    """Bump Cargo.toml, Cargo.lock and CHANGELOG in place (never pushes)."""
    tag_exists = lambda tag: bool(
        subprocess.run(
            ["git", "-C", str(repo), "tag", "--list", tag],
            capture_output=True,
            text=True,
        ).stdout.strip()
    )
    version = validate_version(
        version_arg, _current_version((repo / "Cargo.toml").read_text()), tag_exists
    )

    lock_before = (repo / "Cargo.lock").read_text(encoding="utf-8")
    changelog = (repo / "CHANGELOG.md").read_text(encoding="utf-8")
    subprocess.run(
        [
            sys.executable,
            str(BUMP_SCRIPT),
            "--file",
            str(repo / "Cargo.toml"),
            "--version",
            version,
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    (repo / "Cargo.lock").write_text(
        local_lock_bump(lock_before, version), encoding="utf-8"
    )
    (repo / "CHANGELOG.md").write_text(
        promote_changelog(changelog, version, date), encoding="utf-8"
    )
    return _git(repo, "diff", "--", "Cargo.toml", "Cargo.lock", "CHANGELOG.md")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    prep = sub.add_parser("prepare", help="bump a repo in place without pushing")
    prep.add_argument("--repo", required=True, type=Path)
    prep.add_argument("--version", required=True)
    prep.add_argument("--date", required=True)
    prep.add_argument(
        "--local",
        action="store_true",
        help="explicit acknowledgement that this run never pushes to a remote",
    )
    check = sub.add_parser("check-lock", help="assert the Cargo.lock diff is release-only")
    check.add_argument("--repo", required=True, type=Path)
    check.add_argument("--version", required=True)
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            print(prepare(args.repo, args.version, args.date))
            return 0
        if args.command == "check-lock":
            version = normalize_version(args.version)
            before = _git(args.repo, "show", "HEAD:Cargo.lock")
            after = (args.repo / "Cargo.lock").read_text(encoding="utf-8")
            check_lock_diff(before, after, version)
            print(f"Cargo.lock diff is limited to {ROOT_PACKAGE} version {version}")
            return 0
    except (InvalidRelease, subprocess.CalledProcessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
