#!/usr/bin/env python3
"""CLI bridge for the gated release verifier inside GitHub Actions."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from release_verify import InvalidRelease, verify_release


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--cargo-file", required=True, type=Path)
    parser.add_argument("--changelog-file", required=True, type=Path)
    parser.add_argument("--tag-refs-file", required=True, type=Path)
    parser.add_argument("--release-exists", required=True)
    parser.add_argument("--check-runs", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        result = verify_release(
            repo=args.repo,
            version=args.version,
            sha=args.sha,
            cargo=args.cargo_file.read_text(encoding="utf-8"),
            changelog=args.changelog_file.read_text(encoding="utf-8"),
            tag_refs=tuple(args.tag_refs_file.read_text().splitlines()),
            release_exists=args.release_exists.strip().lower() == "true",
            check_pages=[json.loads(args.check_runs.read_text())],
            ancestor=True,  # checked with `git merge-base --is-ancestor` in the workflow
        )
        args.output.write_text(
            "".join(f"{key}={value}\n" for key, value in result.items()),
            encoding="utf-8",
        )
    except (InvalidRelease, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
