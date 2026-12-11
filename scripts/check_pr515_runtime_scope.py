"""Enforce the exact reviewed scope of the PR #515 crypto/main-runtime bounded
supply-chain review.

Owner-authorized bounded AI-assisted review of the crypto/main-runtime slice
of the grouped dependency PR #515 — sha2 0.11.3, rustls-connector 0.23.12,
uuid 1.29.3, lru 0.19.2, yaml-rust2 0.13.2, actix-rt 2.16.0, actix-files 0.7.5
(see docs/supply-chain/pr515-crypto-runtime-bounded-review.md). cargo-vet does
not enforce feature scope, so this gate fails closed before vet if any
reviewed crate drifts in version, source, checksum or enabled features.

Some reviewed crates legitimately coexist with an older version in the tree
(e.g. sha2 0.10.9, yaml-rust2 0.11.1); only the reviewed version is asserted to
match exactly, and any version NEWER than the reviewed version is rejected as
drift. cargo metadata --locked --all-features covers the resolved target graph,
matching cargo-vet's scope.
"""

import argparse
import json
import pathlib
import subprocess
import sys
import tomllib

SOURCE = "registry+https://github.com/rust-lang/crates.io-index"

# name -> (reviewed version, allowed unified features, Cargo.lock checksum)
REVIEWED = {
    "sha2": (
        "0.11.3",
        # rsa 0.10.0 requires sha2 with `oid`+`zeroize`; the RSA 0.9->0.10
        # migration (PR #524) adds `zeroize` to the unified feature set.
        {"alloc", "default", "oid", "zeroize"},
        "820083d430c52864bf834423fc988cbcf61685d6f9d22a765a64e3f6cfe3521c",
    ),
    "rustls-connector": (
        "0.23.12",
        {"futures", "platform-verifier", "rustls--aws_lc_rs"},
        "304d7aa7911485ca4c16c97575bc4ca7f515da8486e17ae5c296f6d0516e5e3c",
    ),
    "uuid": (
        "1.29.3",
        {"default", "js", "rng", "serde", "std", "v4"},
        "3c14b15dffa2f4bd712103e857140aa04a4f2ff6e955c77d7eb8e53ee02a3b64",
    ),
    "lru": (
        "0.19.2",
        {"default", "hashbrown"},
        "d4e2a1b977b42ee8b53a2a4adbd1183431c493f1d1960b7ccd893e2f0b9407ba",
    ),
    "yaml-rust2": (
        "0.13.2",
        {"default", "encoding"},
        "4a8af4469040402b7fe43c26575bab9a3069f0717c4a2931ecf4fb8728ee4cec",
    ),
    "actix-rt": (
        "2.16.0",
        {"actix-macros", "default", "macros", "net", "signal"},
        "07c6d0b470c2b069868a1dc26ad646516e7d19dbf6f9563997c4a563faff6674",
    ),
    "actix-files": (
        "0.7.5",
        set(),
        "35587505432a51eb52536fbf86c89d57a3ebe792f3eb1d94e01da0b917aa07bc",
    ),
}


def fail(message):
    print("pr515 runtime scope: " + message, file=sys.stderr)
    return 1


def load_metadata(path):
    if path is not None:
        raw = path.read_text()
    else:
        result = subprocess.run(
            ["cargo", "metadata", "--locked", "--all-features", "--format-version", "1"],
            check=True,
            text=True,
            capture_output=True,
        )
        raw = result.stdout
    return json.loads(raw)


def load_lockfile(path):
    if not path.exists():
        raise FileNotFoundError(path)
    data = tomllib.loads(path.read_text())
    entries = {}
    for package in data.get("package", []):
        entries.setdefault(package["name"], []).append(package)
    return entries


def _version_key(version):
    """Orderable version key so 'newer than reviewed' rejects drift."""
    parts = []
    for piece in version.split("."):
        piece = piece.split("-", 1)[0]
        parts.append(int(piece) if piece.isdigit() else 0)
    return tuple(parts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--metadata", type=pathlib.Path, help="Use an existing Cargo metadata snapshot"
    )
    parser.add_argument(
        "--lockfile",
        type=pathlib.Path,
        help="Cargo.lock to verify (default: ./Cargo.lock)",
    )
    args = parser.parse_args()

    try:
        metadata = load_metadata(args.metadata)
    except (OSError, ValueError) as error:
        return fail(f"unreadable cargo metadata: {error}")

    lock_path = args.lockfile or pathlib.Path("Cargo.lock")
    try:
        lock_entries = load_lockfile(lock_path)
    except (OSError, tomllib.TOMLDecodeError) as error:
        return fail(f"unreadable Cargo.lock {lock_path}: {error}")

    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    packages = metadata["packages"]

    for name, (version, features, checksum) in REVIEWED.items():
        matched = [p for p in packages if p["name"] == name]
        if not matched:
            return fail(f"{name} missing from resolve graph")

        newer = [
            p for p in matched
            if _version_key(p.get("version", "0")) > _version_key(version)
        ]
        if newer:
            return fail(
                f"{name} drifted above reviewed {version}: "
                + ", ".join(sorted(p.get("version", "?") for p in newer))
            )

        at_version = [p for p in matched if p.get("version") == version]
        if len(at_version) != 1:
            return fail(
                f"expected exactly one resolved {name} {version}, found {len(at_version)}"
            )
        package = at_version[0]

        if package.get("source") != SOURCE:
            return fail(
                f"{name} {version} source not reviewable: {package.get('source')!r}"
            )
        if package["id"] not in nodes:
            return fail(f"{name} {version} missing from resolve.nodes")

        enabled = set(nodes[package["id"]]["features"])
        unexpected = enabled - features
        missing = features - enabled
        if unexpected or missing:
            return fail(
                f"{name} {version} feature drift: unexpected="
                + ", ".join(sorted(unexpected))
                + " missing="
                + ", ".join(sorted(missing))
            )

        lock_matches = [
            entry
            for entry in lock_entries.get(name, [])
            if entry.get("version") == version
        ]
        if len(lock_matches) != 1:
            return fail(f"Cargo.lock missing reviewed entry for {name} {version}")
        if lock_matches[0].get("checksum") != checksum:
            return fail(f"{name} {version} checksum drift in Cargo.lock")
        if lock_matches[0].get("source") != SOURCE:
            return fail(f"{name} {version} source drift in Cargo.lock")

    print(
        "pr515 runtime scope OK: "
        + ", ".join(
            f"{name} {version}"
            + ("(" + ", ".join(sorted(features)) + ")" if features else "")
            for name, (version, features, _) in REVIEWED.items()
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
