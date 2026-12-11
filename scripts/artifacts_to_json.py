#!/usr/bin/env python3
"""Convert `ref|sha256:digest` lines from publish into notes JSON."""

from __future__ import annotations

import json
import sys


def main() -> int:
    artifacts = []
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        if "|" not in line:
            print(f"error: malformed artifact line: {line!r}", file=sys.stderr)
            return 2
        ref, digest = line.split("|", 1)
        artifacts.append([ref, digest])
    if not artifacts:
        print("error: no artifacts supplied", file=sys.stderr)
        return 2
    print(json.dumps(artifacts))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
