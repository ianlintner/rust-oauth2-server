#!/usr/bin/env python3
"""RED tests for gated release verification and release-note generation.

Run with: python3 scripts/test_release_verify.py
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from build_release_notes import build_release_notes  # noqa: E402
from release_verify import (  # noqa: E402
    InvalidRelease,
    REQUIRED_CHECKS,
    extract_changelog_section,
    find_check_conclusions,
    verify_release,
)

CARGO = """[package]
name = "rust_oauth2_server"
version = "1.1.0"
"""


def write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def check_runs(*, sha: str, name: str, conclusion: str, page: int = 1) -> dict:
    return {
        "total_count": 1,
        "check_runs": [
            {
                "name": name,
                "conclusion": conclusion,
                "head_sha": sha,
                "html_url": f"https://example.test/runs/{name.replace(' ', '-')}-{page}",
            }
        ],
    }


def success_pages(sha: str, *, page: int = 1) -> list[dict]:
    return [check_runs(sha=sha, name=name, conclusion="success", page=page)
            for name in REQUIRED_CHECKS]


class CheckRunTests(unittest.TestCase):
    def test_finds_success_on_exact_sha(self):
        sha = "a" * 40
        found = find_check_conclusions(success_pages(sha), sha)
        for name in REQUIRED_CHECKS:
            self.assertEqual(found[name].conclusion, "success")

    def test_missing_required_check_fails_closed(self):
        sha = "a" * 40
        with self.assertRaisesRegex(InvalidRelease, "missing required check"):
            find_check_conclusions(success_pages(sha)[:1], sha)

    def test_failure_conclusion_fails_closed(self):
        sha = "a" * 40
        pages = success_pages(sha)
        pages[1] = check_runs(sha=sha, name=REQUIRED_CHECKS[1], conclusion="failure")
        with self.assertRaisesRegex(InvalidRelease, "failure"):
            find_check_conclusions(pages, sha)

    def test_success_on_different_sha_fails_closed(self):
        sha = "a" * 40
        other = "b" * 40
        with self.assertRaisesRegex(InvalidRelease, "unexpected head_sha"):
            find_check_conclusions(success_pages(other), sha)

    def test_neutral_conclusion_is_not_success(self):
        sha = "a" * 40
        pages = success_pages(sha)
        pages[0] = check_runs(sha=sha, name=REQUIRED_CHECKS[0], conclusion="neutral")
        with self.assertRaisesRegex(InvalidRelease, "conclusion 'neutral'"):
            find_check_conclusions(pages, sha)


class VerifyReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        write(self.root / "Cargo.toml", CARGO.replace('version = "1.1.0"', 'version = "1.2.0"'))
        write(self.root / "CHANGELOG.md", "# Changelog\n\n## [1.2.0] — 2026-12-11\n\n### Fixed\n\n- A fix\n")
        self.sha = "a" * 40
        self.repo = "ianlintner/rust-oauth2-server"

    def tearDown(self):
        self.tmp.cleanup()

    def verify(self, *, version="1.2.0", sha=None, tag_refs=(), release=False,
               pages=None, ancestor=True, cargo=None, changelog=None):
        if changelog is not None:
            write(self.root / "CHANGELOG.md", changelog)
        if cargo is None:
            cargo = CARGO.replace('version = "1.1.0"', 'version = "1.2.0"')
        return verify_release(
            repo=self.repo,
            version=version,
            sha=sha,
            cargo=cargo,
            changelog=(self.root / "CHANGELOG.md").read_text(),
            tag_refs=tag_refs,
            release_exists=release,
            check_pages=pages if pages is not None else success_pages(self.sha),
            ancestor=ancestor,
        )

    def test_success(self):
        result = self.verify(sha=self.sha)
        self.assertEqual(result, {
            "sha": self.sha,
            "sha_short": self.sha[:7],
            "version": "1.2.0",
            "tag": "v1.2.0",
        })

    def test_version_mismatch_uses_version_at_sha_not_worktree(self):
        with self.assertRaisesRegex(InvalidRelease, "Cargo.toml version"):
            self.verify(sha=self.sha, cargo=CARGO)

    def test_existing_tag_fails(self):
        with self.assertRaisesRegex(InvalidRelease, "tag v1.2.0 already exists"):
            self.verify(sha=self.sha, tag_refs=("v1.2.0",))

    def test_existing_release_fails(self):
        with self.assertRaisesRegex(InvalidRelease, "GitHub release v1.2.0 already exists"):
            self.verify(sha=self.sha, release=True)

    def test_missing_changelog_section_fails(self):
        with self.assertRaisesRegex(InvalidRelease, "CHANGELOG.md has no section"):
            self.verify(sha=self.sha, changelog="# Changelog\n\n## [1.1.0]\n")

    def test_non_ancestor_sha_fails(self):
        with self.assertRaisesRegex(InvalidRelease, "ancestor"):
            self.verify(sha=self.sha, ancestor=False)

    def test_check_page_sourced_from_api(self):
        result = self.verify(sha=self.sha, pages=success_pages(self.sha, page=2))
        self.assertEqual(result["sha"], self.sha)


class ReleaseNotesTests(unittest.TestCase):
    def test_extracts_only_requested_section(self):
        text = (
            "# Changelog\n\n## [1.2.0] — 2026-12-11\n\n### Fixed\n\n- A fix\n\n"
            "## [1.1.0] — 2026-11-01\n\n- Old\n"
        )
        self.assertEqual(
            extract_changelog_section(text, "1.2.0"),
            "## [1.2.0] — 2026-12-11\n\n### Fixed\n\n- A fix",
        )

    def test_missing_section_fails(self):
        with self.assertRaisesRegex(InvalidRelease, "no section"):
            extract_changelog_section("# Changelog\n", "1.2.0")

    def test_build_notes_includes_artifacts_table_and_run_link(self):
        text = "## [1.2.0] — 2026-12-11\n\n### Fixed\n\n- A fix\n"
        notes = build_release_notes(
            changelog=text,
            version="1.2.0",
            sha="abcdef0123456789",
            run_url="https://github.com/ianlintner/rust-oauth2-server/actions/runs/42",
            artifacts=[
                ("ghcr.io/ianlintner/oauth2-server:1.2.0", "sha256:" + "a" * 64),
                ("docker.io/ianlintner/oauth2-server:1.2.0", "sha256:" + "b" * 64),
            ],
        )
        self.assertIn("## [1.2.0] — 2026-12-11", notes)
        self.assertIn("- A fix", notes)
        self.assertIn("## Artifacts", notes)
        self.assertIn("| Image | Digest |", notes)
        self.assertIn(f"ghcr.io/ianlintner/oauth2-server:1.2.0@sha256:{'a' * 64}", notes)
        self.assertIn(f"docker.io/ianlintner/oauth2-server:1.2.0@sha256:{'b' * 64}", notes)
        self.assertIn("abcdef0123456789", notes)
        self.assertIn("https://github.com/ianlintner/rust-oauth2-server/actions/runs/42", notes)
        self.assertNotIn("## [1.1.0]", notes)

    def test_build_notes_rejects_bad_digest(self):
        with self.assertRaisesRegex(InvalidRelease, "digest"):
            build_release_notes(
                changelog="## [1.2.0]\n\n- fix\n",
                version="1.2.0",
                sha="abc",
                run_url="https://example.test/r/1",
                artifacts=[("ghcr.io/x:1.2.0", "not-a-digest")],
            )


class ReleaseTagAssertionTests(unittest.TestCase):
    """Static checks for the tag-SHA guards in the release job."""

    def _workflow(self):
        return (ROOT / ".github" / "workflows" / "release.yml").read_text()

    def test_precreate_guard_uses_ls_remote_exit_code(self):
        workflow = self._workflow()
        self.assertIn(
            'git ls-remote --exit-code --tags origin "refs/tags/${TAG}"',
            workflow,
        )
        # The guard must come before the creation step, not after it.
        guard = workflow.index("Re-check tag availability before create")
        create = workflow.index("Create release (server-side tag)")
        assertion = workflow.index("Assert tag and release resolve to verified SHA")
        self.assertLess(guard, create)
        self.assertLess(create, assertion)

    def test_precreate_guard_also_checks_release_view(self):
        workflow = self._workflow()
        guard_body = workflow.split("Re-check tag availability before create", 1)[1].split(
            "Create release (server-side tag)", 1
        )[0]
        self.assertIn('gh release view "$TAG"', guard_body)
        self.assertIn("exit 1", guard_body)

    def test_postcreate_asserts_release_target_matches_sha(self):
        workflow = self._workflow()
        body = workflow.split("Assert tag and release resolve to verified SHA", 1)[1].split(
            "Read back tag and release", 1
        )[0]
        self.assertIn(
            'gh release view "$TAG" -R "$GITHUB_REPOSITORY" --json targetCommitish --jq .targetCommitish',
            body,
        )
        self.assertIn('"$release_sha" != "$SHA"', body)

    def test_postcreate_asserts_tag_resolves_to_sha(self):
        workflow = self._workflow()
        body = workflow.split("Assert tag and release resolve to verified SHA", 1)[1].split(
            "Read back tag and release", 1
        )[0]
        self.assertIn('git ls-remote --tags origin "refs/tags/${TAG}"', body)
        self.assertIn('"$tag_sha" != "$SHA"', body)
        # Annotated tags peel to ^{} — the peeled commit, not the tag object,
        # is the SHA that must match.
        self.assertIn("ref \"^{}\"", body)

    def test_tag_peel_prefers_annotated_commit(self):
        # Behavioural check for the parsing rule the workflow relies on: given
        # an annotated tag's ls-remote output, the peeled commit is selected.
        sha = "a" * 40
        tag_object = "b" * 40
        ls_remote = (
            f"{tag_object}\trefs/tags/v1.2.0\n"
            f"{sha}\trefs/tags/v1.2.0^{{}}\n"
        )
        lines = [line.split("\t") for line in ls_remote.strip().splitlines()]
        peeled = [obj for obj, ref in lines if ref == "refs/tags/v1.2.0^{}"]
        self.assertEqual(peeled, [sha])
        self.assertNotEqual(peeled[0], tag_object)


class StaticWorkflowAuditTests(unittest.TestCase):
    def _workflow(self):
        return (ROOT / ".github" / "workflows" / "release.yml").read_text()

    def test_no_bypass_tokens_or_main_pushes(self):
        workflow = self._workflow()
        for forbidden in ("RELEASE_TOKEN", "generate-lockfile", "bypass", 'git push origin "$branch"'):
            self.assertNotIn(forbidden, workflow)
        for line in workflow.splitlines():
            if "git push" in line:
                self.fail(f"release.yml must not push branches: {line}")

    def test_jobs_and_permissions(self):
        workflow = self._workflow()
        for job in ("verify:", "build-binaries:", "publish:", "release:"):
            self.assertIn(f"  {job}", workflow)
        self.assertIn("  group: release\n", workflow)
        self.assertIn("  cancel-in-progress: false\n", workflow)
        self.assertIn("  contents: read\n", workflow)
        self.assertIn("release_verify_cli.py", workflow)
        self.assertIn("build_release_notes.py", workflow)

    def test_no_dynamic_checkout_action_in_cached_jobs(self):
        workflow = self._workflow()
        for line in workflow.splitlines():
            if line.strip().startswith("ref: ${{ needs.verify.outputs.sha }}"):
                self.fail(f"dynamic checkout ref must be a shell step: {line}")
        self.assertGreaterEqual(workflow.count("git checkout --detach \"$SHA\""), 3)

    def test_no_shell_template_interpolation(self):
        workflow = self._workflow()
        for line in workflow.splitlines():
            if "${{" in line and ("echo " in line or "git " in line or "gh " in line):
                self.fail(f"template expression in shell command: {line}")

    def test_ci_tag_publish_path_untouched(self):
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
        self.assertIn("  docker-publish:\n", ci)


if __name__ == "__main__":
    unittest.main(verbosity=2)
