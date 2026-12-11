"""Regression tests for the PR #515 crypto/main-runtime audit scope gate.

Covers owner-authorized exact version/source/checksum/feature pinning for the
seven reviewed crates, including the multi-version semantics: an older version
coexisting in the tree is accepted, a version newer than reviewed is rejected.
"""

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).with_name("check_pr515_runtime_scope.py")

REVIEWED = {
    # sha2 feature set includes `zeroize` from rsa 0.10.0 (PR #524).
    "sha2": ("0.11.3", ["alloc", "default", "oid", "zeroize"]),
    "rustls-connector": ("0.23.12", ["futures", "platform-verifier", "rustls--aws_lc_rs"]),
    "uuid": ("1.29.3", ["default", "js", "rng", "serde", "std", "v4"]),
    "lru": ("0.19.2", ["default", "hashbrown"]),
    "yaml-rust2": ("0.13.2", ["default", "encoding"]),
    "actix-rt": ("2.16.0", ["actix-macros", "default", "macros", "net", "signal"]),
    "actix-files": ("0.7.5", []),
}

SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
CHECKSUMS = {
    "sha2": "820083d430c52864bf834423fc988cbcf61685d6f9d22a765a64e3f6cfe3521c",
    "rustls-connector": "304d7aa7911485ca4c16c97575bc4ca7f515da8486e17ae5c296f6d0516e5e3c",
    "uuid": "3c14b15dffa2f4bd712103e857140aa04a4f2ff6e955c77d7eb8e53ee02a3b64",
    "lru": "d4e2a1b977b42ee8b53a2a4adbd1183431c493f1d1960b7ccd893e2f0b9407ba",
    "yaml-rust2": "4a8af4469040402b7fe43c26575bab9a3069f0717c4a2931ecf4fb8728ee4cec",
    "actix-rt": "07c6d0b470c2b069868a1dc26ad646516e7d19dbf6f9563997c4a563faff6674",
    "actix-files": "35587505432a51eb52536fbf86c89d57a3ebe792f3eb1d94e01da0b917aa07bc",
}


def build_fixture(overrides=None, drop_packages=(), drop_nodes=(), drop_lock_entries=()):
    overrides = overrides or {}
    packages = []
    nodes = []
    lock_sections = []
    for name, (version, features) in REVIEWED.items():
        if name in drop_packages:
            continue
        crate = overrides.get(name, {})
        identifier = f"{name} {version}#{name}@{version}"
        package_version = crate.get("version", version)
        package_source = crate.get("source", SOURCE)
        lock_source = crate.get("lock_source", SOURCE)
        packages.append(
            {
                "name": name,
                "version": package_version,
                "source": package_source,
                "id": identifier,
            }
        )
        if name not in drop_nodes:
            nodes.append({"id": identifier, "features": crate.get("features", features)})
        if name not in drop_lock_entries:
            lock_checksum = crate.get("checksum", CHECKSUMS[name])
            lock_sections.append(
                '[[package]]\n'
                f'name = "{name}"\n'
                f'version = "{package_version}"\n'
                f'source = "{lock_source}"\n'
                f'checksum = "{lock_checksum}"\n'
            )
    metadata = {"packages": packages, "resolve": {"nodes": nodes}}
    return metadata, "\n".join(lock_sections)


class ScopeTests(unittest.TestCase):
    def run_gate(self, metadata, lockfile, extra_args=()):
        self.assertTrue(SCRIPT.exists(), "missing pr515 runtime scope gate")
        with tempfile.TemporaryDirectory(dir=pathlib.Path(__file__).parent) as directory:
            directory = pathlib.Path(directory)
            metadata_path = directory / "metadata.json"
            lock_path = directory / "Cargo.lock"
            if isinstance(metadata, str):
                metadata_path.write_text(metadata)
            else:
                metadata_path.write_text(json.dumps(metadata))
            if lockfile is not None:
                lock_path.write_text(lockfile)
            args = [sys.executable, str(SCRIPT), "--metadata", str(metadata_path)]
            if lockfile is not None:
                args += ["--lockfile", str(lock_path)]
            return subprocess.run(
                [*args, *extra_args],
                text=True,
                capture_output=True,
                check=False,
            )

    def test_reviewed_set_is_accepted(self):
        result = self.run_gate(*build_fixture())
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_missing_lockfile_is_rejected(self):
        metadata, _ = build_fixture()
        missing = pathlib.Path(__file__).with_name("does-not-exist-Cargo.lock")
        result = self.run_gate(metadata, None, extra_args=["--lockfile", str(missing)])
        self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_feature_expansion_is_rejected(self):
        metadata, lock = build_fixture(
            overrides={"sha2": {"features": ["alloc", "default", "oid", "std"]}}
        )
        result = self.run_gate(metadata, lock)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("std", result.stderr)

    def test_missing_reviewed_feature_is_rejected(self):
        metadata, lock = build_fixture(
            overrides={"uuid": {"features": ["default", "std"]}}
        )
        result = self.run_gate(metadata, lock)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("serde", result.stderr)

    def test_newer_version_is_rejected(self):
        # sha2 0.12.x is newer than reviewed 0.11.3 -> must be rejected.
        metadata, lock = build_fixture(
            overrides={"sha2": {"version": "0.12.0"}}
        )
        result = self.run_gate(metadata, lock)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("drifted above reviewed", result.stderr)
        self.assertIn("0.12.0", result.stderr)

    def test_older_coexisting_version_is_accepted(self):
        # sha2 0.10.9 legitimately coexists in the tree -> accepted.
        metadata, lock = build_fixture()
        additional = {
            "name": "sha2",
            "version": "0.10.9",
            "source": SOURCE,
            "id": f"{SOURCE}#sha2@0.10.9",
        }
        metadata["packages"].append(additional)
        metadata["resolve"]["nodes"].append(
            {"id": additional["id"], "features": ["std", "default"]}
        )
        lock += (
            '\n[[package]]\n'
            'name = "sha2"\n'
            'version = "0.10.9"\n'
            f'source = "{SOURCE}"\n'
            'checksum = "0000000000000000000000000000000000000000000000000000000000000000"\n'
        )
        result = self.run_gate(metadata, lock)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_source_drift_is_rejected(self):
        metadata, lock = build_fixture(
            overrides={"uuid": {"source": "git+https://github.com/example/uuid"}}
        )
        result = self.run_gate(metadata, lock)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("source", result.stderr)

    def test_lockfile_source_drift_is_rejected(self):
        metadata, lock = build_fixture(
            overrides={"uuid": {"lock_source": "git+https://github.com/example/uuid"}}
        )
        result = self.run_gate(metadata, lock)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("source drift in Cargo.lock", result.stderr)

    def test_missing_resolve_node_is_rejected(self):
        metadata, lock = build_fixture(drop_nodes=("actix-rt",))
        result = self.run_gate(metadata, lock)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("resolve.nodes", result.stderr)

    def test_missing_package_is_rejected(self):
        metadata, lock = build_fixture(drop_packages=("lru",))
        result = self.run_gate(metadata, lock)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("lru", result.stderr)

    def test_missing_lock_entry_is_rejected(self):
        metadata, lock = build_fixture(drop_lock_entries=("yaml-rust2",))
        result = self.run_gate(metadata, lock)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("yaml-rust2", result.stderr)

    def test_checksum_drift_is_rejected(self):
        metadata, lock = build_fixture(
            overrides={"actix-files": {"checksum": "0" * 64}}
        )
        result = self.run_gate(metadata, lock)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checksum", result.stderr)

    def test_malformed_metadata_json_is_rejected(self):
        result = self.run_gate("{not json", "")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pr515 runtime scope:", result.stderr)

    def test_malformed_lockfile_toml_is_rejected(self):
        metadata, _ = build_fixture()
        result = self.run_gate(metadata, "this = = broken")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pr515 runtime scope:", result.stderr)


if __name__ == "__main__":
    unittest.main()
