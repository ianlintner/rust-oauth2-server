"""Exercise the report gate with per-profile JSON files, as in CI."""

import importlib.util
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "check_conformance_reports", Path(__file__).resolve().with_name("check_conformance_reports.py")
)
assert spec and spec.loader
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

PROFILES = [
    "core", "token-lifecycle", "oidc-basic", "extended-grants",
    "sender-constrained", "operations", "resource", "hardening",
]
REQUIREMENT = "HARD-KEY-prefer-ec-eddsa"


class ReportGateTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.deviation: dict = {
            "requirement": REQUIREMENT, "profile": "hardening",
            "reason": "Signing key preference", "until": "2.0.0",
        }
        self.manifest: dict = {
            "implementation": "rust-oauth2-server", "contract": "a" * 40,
            "profiles": PROFILES.copy(), "deviations": [self.deviation],
        }
        self.reports: dict[str, dict] = {
            name: {
                "implementation": self.manifest["implementation"],
                "contract": self.manifest["contract"], "profile": name,
                "results": [{"id": "ok", "profile": name, "status": "stable", "outcome": "pass"}],
            }
            for name in PROFILES
        }
        self.preference: dict = {
            "id": "hardening.key-strength.prefer-ec-eddsa", "profile": "hardening",
            "status": "reference-deviation", "outcome": "deferred", "requirements": [REQUIREMENT],
        }
        self.reports["hardening"]["results"].append(self.preference)

    def check(self, expected):
        manifest = self.root / "manifest.json"
        manifest.write_text(json.dumps(self.manifest))
        for name, report in self.reports.items():
            (self.root / f"conformance-{name}.json").write_text(json.dumps(report))
        with redirect_stderr(io.StringIO()) as errors:
            code = gate.main(["--manifest-json", str(manifest), "--reports-dir", str(self.root)])
        self.assertEqual(code, expected, errors.getvalue())
        return errors.getvalue()

    def test_all_eight_profiles_with_declared_deferred_preference(self):
        self.check(0)

    def test_declaration_never_excuses_stable_failure(self):
        self.reports["hardening"]["results"].append(
            dict(self.preference, id="required", status="stable", outcome="fail")
        )
        self.check(1)

    def test_undeclared_nonpass(self):
        self.manifest.pop("deviations")
        for outcome in ("fail", "deferred"):
            with self.subTest(outcome=outcome):
                self.preference["outcome"] = outcome
                self.assertIn("undeclared", self.check(1))

    def test_declaration_scoped_to_another_profile(self):
        self.deviation["profile"] = "resource"
        messages = self.check(1)
        self.assertIn("undeclared", messages)
        self.assertIn("stale deviation", messages)

    def test_passing_preference_makes_deviation_stale(self):
        self.preference["outcome"] = "pass"
        self.assertIn(f"stale deviation {REQUIREMENT}: remove from conformance.yaml", self.check(1))

    def test_unscoped_deviation_matches_any_requirement_across_profiles(self):
        self.deviation.pop("profile")
        self.preference["requirements"] = ["OTHER-req", REQUIREMENT]
        self.preference["outcome"] = "fail"
        self.reports["core"]["results"].append(dict(self.preference, profile="core", outcome="pass"))
        self.check(0)

    def test_overlapping_deviation_scopes_fail_in_either_order(self):
        scoped = self.deviation
        global_entry = scoped.copy()
        global_entry.pop("profile")
        for first, second in (
            (scoped, scoped), (global_entry, global_entry),
            (global_entry, scoped), (scoped, global_entry),
        ):
            with self.subTest(first=first, second=second):
                self.manifest["deviations"] = [first, dict(second, reason="Another justification")]
                self.assertIn(f"overlapping deviation {REQUIREMENT}", self.check(1))

    def test_same_requirement_in_distinct_profiles_is_not_redundant(self):
        self.manifest["deviations"].append(dict(self.deviation, profile="core"))
        self.reports["core"]["results"].append(dict(self.preference, profile="core"))
        self.check(0)

    def test_pass_without_deviations(self):
        self.manifest.pop("deviations")
        self.preference["outcome"] = "pass"
        self.check(0)

    def test_missing_report(self):
        del self.reports["resource"]
        self.check(1)

    def test_wrong_report_identity(self):
        for key in ("contract", "implementation", "profile"):
            with self.subTest(key=key):
                report = self.reports["core"]
                original = report[key]
                report[key] = "other"
                self.check(1)
                report[key] = original

    def test_profile_needs_passing_stable_result(self):
        self.reports["core"]["results"] = []
        self.check(1)

    def test_mislabelled_result(self):
        self.preference["profile"] = "core"
        self.check(1)

    def test_malformed_report(self):
        for results in (None, [{}], [dict(self.preference, requirements=REQUIREMENT)]):
            with self.subTest(results=results):
                self.reports["hardening"]["results"] = results
                self.check(2)

    def test_unknown_status_cannot_hide_a_failure(self):
        self.reports["core"]["results"].append(
            {"id": "misspelled", "profile": "core", "status": "stabl", "outcome": "fail"}
        )
        self.check(2)

    def test_unknown_outcome_cannot_keep_deviation_active(self):
        self.preference["outcome"] = "unknown"
        self.check(2)

    def test_unreadable_json(self):
        del self.reports["core"]
        (self.root / "conformance-core.json").write_text("{")
        self.check(2)

    def test_unclaimed_deviation_profile(self):
        self.deviation["profile"] = "unclaimed"
        self.assertIn("unclaimed profile", self.check(1))

    def test_invalid_manifest(self):
        for key, value in [
            ("unexpected", True), ("implementation", "Rust"), ("implementation", "rust\n"),
            ("contract", "bfb4585"), ("contract", "1.2.3\n"), ("contract", 123),
            ("profiles", []), ("profiles", ["core", "core"]), ("profiles", [""]),
            ("profiles", [None]), ("profiles", "core"), ("profiles", ["../core"]),
            ("endpoint", "ftp://example.org"), ("deviations", {}), ("deviations", [None]),
        ]:
            with self.subTest(key=key, value=value):
                original = self.manifest
                self.manifest = {**original, key: value}
                self.check(2)
                self.manifest = original

    def test_invalid_deviation(self):
        for key, value in [
            ("owner", "crypto"), ("until", "next"), ("until", "2.0.0\n"),
            ("reason", "123456789"), ("reason", None), ("requirement", "bad"),
            ("requirement", REQUIREMENT + "\n"), ("profile", None),
        ]:
            with self.subTest(key=key, value=value):
                self.manifest["deviations"] = [{**self.deviation, key: value}]
                self.check(2)

    def test_semver_contract_and_optional_endpoint(self):
        self.manifest.update(contract="1.2.3", endpoint="https://example.org")
        for report in self.reports.values():
            report["contract"] = "1.2.3"
        self.check(0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
