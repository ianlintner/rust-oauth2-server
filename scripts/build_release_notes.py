#!/usr/bin/env python3
"""Build release notes from a CHANGELOG section, image digests and SHA256SUMS.txt."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from release_verify import InvalidRelease, extract_changelog_section

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def build_release_notes(
    *,
    changelog: str,
    version: str,
    sha: str,
    run_url: str,
    artifacts: list[tuple[str, str]],
    checksums: str,
) -> str:
    section = extract_changelog_section(changelog, version)
    if not artifacts:
        raise InvalidRelease("no published image artifacts were supplied")
    rows = []
    for ref, digest in artifacts:
        if not DIGEST_RE.fullmatch(digest):
            raise InvalidRelease(f"invalid digest for {ref!r}: {digest!r}")
        rows.append(f"| `{ref}@{digest}` | `{digest}` |")
    files = []
    for line in checksums.splitlines():
        match = re.fullmatch(r"([a-f0-9]{64})  ([a-zA-Z0-9_-][a-zA-Z0-9_.-]*)", line)
        if not match:
            raise InvalidRelease(f"invalid SHA256SUMS.txt entry: {line!r}")
        digest, name = match.groups()
        files.append(f"| `{name}` | `{digest}` |")
    if not files:
        raise InvalidRelease("no file checksums supplied")
    return "\n".join(
        [
            section,
            "",
            "## Artifacts",
            "",
            "All images are multi-arch (`linux/amd64`, `linux/arm64`).",
            "",
            "| Image | Digest |",
            "| --- | --- |",
            *rows,
            "",
            "Verify the downloaded binaries and SPDX SBOMs with `sha256sum -c SHA256SUMS.txt`.",
            "",
            "| File | SHA-256 |",
            "| --- | --- |",
            *files,
            "",
            f"- Source commit: `{sha}`",
            f"- Workflow run: {run_url}",
            "",
            "Verify a published tag with",
            f"`docker buildx imagetools inspect ghcr.io/ianlintner/oauth2-server:{version}`.",
            "",
        ]
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--changelog", required=True, type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--run-url", required=True)
    parser.add_argument("--artifacts", required=True, type=Path)
    parser.add_argument("--checksums", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        artifacts = [tuple(item) for item in json.loads(args.artifacts.read_text())]
        notes = build_release_notes(
            changelog=args.changelog.read_text(encoding="utf-8"),
            version=args.version,
            sha=args.sha,
            run_url=args.run_url,
            artifacts=artifacts,
            checksums=args.checksums.read_text(encoding="utf-8"),
        )
        args.output.write_text(notes, encoding="utf-8")
    except (InvalidRelease, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
