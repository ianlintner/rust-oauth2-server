"""Check all claimed conformance profiles together against the manifest."""

import argparse
import json
import re
import sys
from pathlib import Path

SEMVER = r"\d+\.\d+\.\d+"


def require_pattern(obj, key, pattern):
    value = obj.get(key)
    if not isinstance(value, str) or not re.fullmatch(pattern, value, re.ASCII):
        raise ValueError(f"invalid manifest field: {key}")


def validate_manifest(manifest):
    allowed = {"implementation", "contract", "profiles", "endpoint", "deviations"}
    if not isinstance(manifest, dict) or manifest.keys() - allowed:
        raise ValueError("expected manifest object with only known fields")
    require_pattern(manifest, "implementation", r"[a-z][a-z0-9-]*")
    require_pattern(manifest, "contract", rf"({SEMVER}|[0-9a-f]{{40}})")
    if "endpoint" in manifest:
        require_pattern(manifest, "endpoint", r"https?://[^/?#\s]+\S*")
    profiles = manifest.get("profiles")
    if not isinstance(profiles, list) or not profiles:
        raise ValueError("expected a non-empty profiles list")
    if not all(isinstance(p, str) and p and Path(p).name == p for p in profiles):
        raise ValueError("expected non-empty profile names without path separators")
    if len(set(profiles)) != len(profiles):
        raise ValueError("duplicate profiles")

    deviations = manifest.get("deviations", [])
    if not isinstance(deviations, list):
        raise ValueError("expected a deviations list")
    for item in deviations:
        if not isinstance(item, dict) or item.keys() - {"requirement", "reason", "profile", "until"}:
            raise ValueError("expected deviation object with only known fields")
        require_pattern(item, "requirement", r"[A-Z][A-Z0-9]*(?:[0-9])?-[A-Za-z0-9._-]+")
        if not isinstance(item.get("reason"), str) or len(item["reason"]) < 10:
            raise ValueError("deviation reason must contain at least 10 characters")
        if "profile" in item and (not isinstance(item["profile"], str) or not item["profile"]):
            raise ValueError("expected a non-empty deviation profile")
        if "until" in item:
            require_pattern(item, "until", SEMVER)


def read_report(path):
    report = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(report, dict) or not isinstance(report.get("results"), list):
        raise ValueError(f"{path}: expected report with a results array")
    for index, result in enumerate(report["results"]):
        if not isinstance(result, dict) or not all(
            isinstance(result.get(key), str) and result[key]
            for key in ("id", "profile", "status", "outcome")
        ):
            raise ValueError(f"{path}: malformed result {index}")
        if result["status"] not in ("draft", "stable", "reference-deviation", "retired"):
            raise ValueError(f"{path}: unknown status in result {index}")
        if result["outcome"] not in ("pass", "fail", "deferred"):
            raise ValueError(f"{path}: unknown outcome in result {index}")
        requirements = result.get("requirements", [])
        if not isinstance(requirements, list) or not all(isinstance(r, str) for r in requirements):
            raise ValueError(f"{path}: invalid requirements in result {index}")
    return report


def check_reports(manifest, directory):
    errors = []
    declared = set()
    for deviation in manifest.get("deviations", []):
        requirement, scope = deviation["requirement"], deviation.get("profile")
        if any(req == requirement and (scope is None or other in (None, scope))
               for req, other in declared):
            errors.append(f"overlapping deviation {requirement}: keep only disjoint profile scopes")
        declared.add((requirement, scope))
        if scope is not None and scope not in manifest["profiles"]:
            errors.append(f"{requirement}: unclaimed profile {scope}")
    unused = declared.copy()
    for profile in manifest["profiles"]:
        path = directory / f"conformance-{profile}.json"
        try:
            report = read_report(path)
        except FileNotFoundError:
            errors.append(f"missing report: {path}")
            continue
        expected = {
            "profile": profile, "contract": manifest["contract"],
            "implementation": manifest["implementation"],
        }
        for key, value in expected.items():
            if report.get(key) != value:
                errors.append(f"{path}: expected {key} {value}")
        stable_passes = 0
        for result in report["results"]:
            if result["profile"] != profile:
                errors.append(f"{path}: wrong profile on {result['id']}")
                continue
            if result["status"] == "stable":
                if result["outcome"] == "pass":
                    stable_passes += 1
                else:
                    errors.append(f"{profile}: stable scenario {result['id']} did not pass")
            elif result["status"] == "reference-deviation" and result["outcome"] != "pass":
                matches = {
                    (req, scope) for req, scope in declared
                    if scope in (None, profile) and req in result.get("requirements", [])
                }
                if not matches:
                    errors.append(f"{profile}: undeclared reference-deviation {result['id']}")
                unused.difference_update(matches)
        if not stable_passes:
            errors.append(f"{profile}: no passing stable scenarios")
    for requirement, _ in unused:
        errors.append(f"stale deviation {requirement}: remove from conformance.yaml")
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest-json", type=Path, required=True)
    parser.add_argument("--reports-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        manifest = json.loads(args.manifest_json.read_text(encoding="utf-8"))
        validate_manifest(manifest)
        errors = check_reports(manifest, args.reports_dir)
    except (OSError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 2
    for error in errors:
        print(error, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
