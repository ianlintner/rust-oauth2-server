#!/usr/bin/env python3
"""RED tests for gated release verification and release-note generation.

Run with: python3 scripts/test_release_verify.py
"""

from __future__ import annotations

import json
import re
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


REPO = "ianlintner/rust-oauth2-server"
CI = ("Security (audit, deny, vet)", "Checks (fmt, clippy, test)",
      "OAuth2 conformance (claimed profiles)", "Database Tests (postgres, mongo)")
SCAN = "Gitleaks (blocking)"


def workflow(sha, scan=False):
    file = "supply-chain-scan.yml" if scan else "ci.yml"
    return {"total_count": 1, "workflow_runs": [{
        "id": 20 if scan else 10, "check_suite_id": 42 if scan else 41,
        "path": f".github/workflows/{file}", "head_sha": sha, "head_branch": "main",
        "event": "push", "status": "completed", "conclusion": "success",
        "repository": {"full_name": REPO}, "head_repository": {"full_name": REPO},
    }]}


def check_runs(*, sha: str, name: str, conclusion: str, page: int = 1) -> dict:
    return {
        "total_count": 1,
        "check_runs": [
            {
                "name": name,
                "conclusion": conclusion,
                "head_sha": sha,
                "app": {"id": 15368}, "status": "completed",
                "check_suite": {"id": 42 if name == SCAN else 41},
                "details_url": f"https://github.com/{REPO}/actions/runs/{20 if name == SCAN else 10}/job/{page}",
                "html_url": f"https://example.test/runs/{name.replace(' ', '-')}-{page}",
            }
        ],
    }


def success_pages(sha: str, *, page: int = 1) -> list[dict]:
    return [check_runs(sha=sha, name=name, conclusion="success", page=page)
            for name in (*CI, SCAN)]


def conclusions(pages, sha):
    return find_check_conclusions(pages, sha, REPO, workflow(sha), workflow(sha, True))


class CheckRunTests(unittest.TestCase):
    def test_finds_success_on_exact_sha(self):
        self.assertEqual(set(REQUIRED_CHECKS), {*CI, SCAN})
        sha = "a" * 40
        found = conclusions(success_pages(sha), sha)
        for name in REQUIRED_CHECKS:
            self.assertEqual(found[name], "success")

    def test_unrelated_suites_neither_block_nor_satisfy_push_checks(self):
        sha = "a" * 40
        for i, name in enumerate((*CI, SCAN)):
            other = check_runs(sha=sha, name=name, conclusion="failure")
            item = other["check_runs"][0]
            item.update(check_suite={"id": 99}, details_url=f"https://github.com/{REPO}/actions/runs/90/job/1")
            bound = success_pages(sha)
            with self.subTest(name=name):
                self.assertEqual(conclusions([other, *bound], sha)[name], "success")
                item["conclusion"] = "success"
                current = bound.pop(i)
                with self.assertRaisesRegex(InvalidRelease, "missing required check"):
                    conclusions([*bound, other], sha)
                for change in ({"status": "queued"}, {"conclusion": "failure"}, {"head_sha": "b" * 40}):
                    bad = {"check_runs": [dict(current["check_runs"][0], **change)]}
                    with self.assertRaises(InvalidRelease):
                        conclusions([*bound, current, bad, other], sha)

    def test_missing_required_check_fails_closed(self):
        sha = "a" * 40
        with self.assertRaisesRegex(InvalidRelease, "missing required check"):
            conclusions(success_pages(sha)[:1], sha)

    def test_failure_conclusion_fails_closed(self):
        sha = "a" * 40
        pages = success_pages(sha)
        pages[1] = check_runs(sha=sha, name=REQUIRED_CHECKS[1], conclusion="failure")
        with self.assertRaisesRegex(InvalidRelease, "failure"):
            conclusions(pages, sha)

    def test_success_on_different_sha_fails_closed(self):
        sha = "a" * 40
        other = "b" * 40
        with self.assertRaisesRegex(InvalidRelease, "unexpected head_sha"):
            conclusions(success_pages(other), sha)

    def test_neutral_conclusion_is_not_success(self):
        sha = "a" * 40
        pages = success_pages(sha)
        pages[0] = check_runs(sha=sha, name=REQUIRED_CHECKS[0], conclusion="neutral")
        with self.assertRaisesRegex(InvalidRelease, "conclusion 'neutral'"):
            conclusions(pages, sha)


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

    def verify(self, *, version="1.2.0", sha=None, release="absent", dry=False,
               pages=None, ancestor=True, cargo=None, changelog=None, ci=None, scan=None,
               tag_sha="a" * 40):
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
            tag_mode="existing", tag_sha=tag_sha, release_state=release, dry_run=dry,
            ci_runs=workflow(self.sha) if ci is None else ci,
            supply_chain_runs=workflow(self.sha, True) if scan is None else scan,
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
            "dry_run": "false", "prerelease": "false",
        })

    def test_version_mismatch_uses_version_at_sha_not_worktree(self):
        with self.assertRaisesRegex(InvalidRelease, "Cargo.toml version"):
            self.verify(sha=self.sha, cargo=CARGO)

    def test_missing_or_moved_tag_fails(self):
        for tag in ("", "b" * 40):
            with self.assertRaisesRegex(InvalidRelease, "tag v1.2.0"):
                self.verify(sha=self.sha, tag_sha=tag)

    def test_existing_release_fails(self):
        with self.assertRaisesRegex(InvalidRelease, "GitHub release v1.2.0 already exists"):
            self.verify(sha=self.sha, release="exists")

    def test_rehearsal_requires_checks_but_not_version_cut_or_unused_tag(self):
        args = dict(sha=self.sha, dry=True, changelog="## [Unreleased]\n- fix", tag_sha="")
        self.assertEqual(self.verify(**args, release="exists")["dry_run"], "true")
        with self.assertRaisesRegex(InvalidRelease, "missing required check"):
            self.verify(**args, pages=success_pages(self.sha)[:-1])
        with self.assertRaisesRegex(InvalidRelease, "no section"):
            self.verify(sha=self.sha, changelog=args["changelog"])

    def test_unknown_release_state_never_means_absent(self):
        for dry in (True, False):
            with self.assertRaisesRegex(InvalidRelease, "release state"):
                self.verify(sha=self.sha, dry=dry, release="error")

    def test_wrong_or_ambiguous_workflow_rejected_even_in_rehearsal(self):
        for scan in (True, False):
            for key, value in (("event", "pull_request"), ("head_branch", "dev"),
                               ("head_sha", "b" * 40), ("status", "queued"),
                               ("path", ".github/workflows/other.yml"), ("conclusion", "failure"),
                               ("repository", {}), ("head_repository", {}), ("id", None)):
                payload = workflow(self.sha, scan)
                payload["workflow_runs"][0][key] = value
                with self.subTest(scan=scan, key=key), self.assertRaises(InvalidRelease):
                    self.verify(sha=self.sha, dry=True, **{"scan" if scan else "ci": payload})
        for count in (0, 2):
            payload = workflow(self.sha)
            payload["workflow_runs"] *= count
            with self.assertRaises(InvalidRelease):
                self.verify(sha=self.sha, ci=payload)

    def test_step_gated_success_without_database_tests_is_not_a_code_run(self):
        pages = success_pages(self.sha)
        db = pages.pop(CI.index("Database Tests (postgres, mongo)"))
        db["check_runs"][0]["conclusion"] = "skipped"
        for dry in (True, False):
            for evidence in (pages, [*pages, db]):
                with self.subTest(dry=dry, jobs=len(evidence)):
                    with self.assertRaisesRegex(InvalidRelease, "Database Tests"):
                        self.verify(sha=self.sha, pages=evidence, dry=dry)

    def test_named_checks_cannot_come_from_another_run_or_app(self):
        for i, name in enumerate((*CI, SCAN)):
            for key, value in (("app", {"id": 1}), ("check_suite", {"id": 99}),
                               ("details_url", f"https://github.com/{REPO}/actions/runs/100/job/1"),
                               ("status", "queued")):
                pages = success_pages(self.sha)
                pages[i]["check_runs"][0][key] = value
                with self.subTest(name=name, key=key), self.assertRaises(InvalidRelease):
                    self.verify(sha=self.sha, pages=pages)

    def test_rc_classification(self):
        version = "1.2.0-rc.2"
        result = self.verify(sha=self.sha, version=version, cargo=CARGO.replace("1.1.0", version),
                             changelog=f"## [{version}]\n- fix")
        self.assertEqual(result["prerelease"], "true")
        with self.assertRaisesRegex(InvalidRelease, "invalid version"):
            self.verify(sha=self.sha, version="1.2.0-rc.bad")

    def test_cli_slurped_check_pages_and_both_workflows(self):
        out = self.root / "outputs"
        cmd = [sys.executable, str(ROOT / "scripts/release_verify_cli.py"), "--repo", REPO,
               "--version", "1.2.0", "--sha", self.sha, "--tag-mode", "existing",
               "--tag-sha", self.sha, "--cargo-file", "Cargo.toml", "--changelog-file", "CHANGELOG.md",
               "--output", str(out), "--release-state", "absent"]
        for key, data in (("ci-runs", workflow(self.sha)), ("supply-chain-runs", workflow(self.sha, True)),
                          ("check-runs", success_pages(self.sha))):
            cmd.extend(["--" + key, str(write(self.root / key, json.dumps(data)))])
        proc = subprocess.run(cmd, cwd=self.root, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("dry_run=false\n", out.read_text())
        write(self.root / "supply-chain-runs", "{}")
        self.assertNotEqual(subprocess.run(cmd + ["--dry-run"], cwd=self.root, capture_output=True).returncode, 0)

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
            checksums=f"{'c' * 64}  rust_oauth2_server-amd64\n{'d' * 64}  image-arm64.spdx.json\n",
            run_url="https://github.com/ianlintner/rust-oauth2-server/actions/runs/42",
            artifacts=[
                ("ghcr.io/ianlintner/oauth2-server:1.2.0", "sha256:" + "a" * 64),
                ("docker.io/ianlintner/oauth2-server:1.2.0", "sha256:" + "b" * 64),
            ],
        )
        self.assertIn("## [1.2.0] — 2026-12-11", notes)
        self.assertIn("- A fix", notes)
        self.assertIn("## Artifacts", notes)
        self.assertIn("| File | SHA-256 |", notes)
        self.assertIn(f"| `image-arm64.spdx.json` | `{'d' * 64}` |", notes)
        self.assertIn(f"| `rust_oauth2_server-amd64` | `{'c' * 64}` |", notes)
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
                checksums="",
                run_url="https://example.test/r/1",
                artifacts=[("ghcr.io/x:1.2.0", "not-a-digest")],
            )


class ReleaseWorkflowTests(unittest.TestCase):
    def setUp(self):
        workflow = (ROOT / '.github/workflows/release.yml').read_text()
        self.header, body = workflow.split('\njobs:\n')
        parts = re.split(r'^  ([a-z-]+):\n', body, flags=re.M)
        self.jobs = dict(zip(parts[1::2], parts[2::2]))

    def test_dispatch_is_read_only(self):
        self.assertEqual(set(self.jobs), {'verify', 'build-binaries', 'publish-dry-run', 'publish', 'release'})
        for body in [self.header, *(self.jobs[j] for j in ('verify', 'build-binaries', 'publish-dry-run'))]:
            self.assertNotRegex(body, r': write|environment:|secrets\.|login-action|push: true|attest-build')
        dry = self.jobs['publish-dry-run']
        for item in ("if: needs.verify.outputs.dry_run == 'true'", 'push: false', 'sbom: true',
                     'linux/amd64,linux/arm64', 'type=oci', 'spdxVersion'):
            self.assertIn(item, dry)
        self.assertIn('spdx-json', self.jobs['build-binaries'])
        self.assertIn('SHA256SUMS.txt', self.jobs['build-binaries'])

    def test_live_jobs_reverify_before_writes(self):
        gate = self.jobs['verify']
        for item in ('&verify', 'args=(--dry-run)', '--tag-mode existing', 'git merge-base --is-ancestor',
                     'ci.yml/runs?', 'supply-chain-scan.yml/runs?', '--supply-chain-runs',
                     'GITHUB_REPOSITORY_OWNER', 'refs/tags/$TAG', '--release-state "$state"'):
            self.assertIn(item, gate)
        for name, operation in [('publish', 'push: true'), ('release', 'gh release create')]:
            job = self.jobs[name]
            for item in ("    if: needs.verify.outputs.dry_run != 'true'", "github.event_name == 'push'",
                         'environment: release', 'id-token: write', 'attestations: write',
                         'actions/attest-build-provenance@'):
                self.assertIn(item, job)
            self.assertLess(job.index('- *verify'), job.index(operation))
        release = self.jobs['release']
        for item in ('--prerelease --latest=false', '--verify-tag', './release-assets/*',
                     '--checksums', 'subject-path: release-assets/*'):
            self.assertIn(item, release)
        post = release.split('gh release create')[1]
        self.assertIn('targetCommitish', post)
        self.assertIn('git ls-remote --exit-code', post)

    def test_only_http_404_counts_as_absent(self):
        gate = self.jobs['verify']
        self.assertIn('if headers=', gate)
        probe = 'if headers=' + gate.split('if headers=')[1].split('\n          fi')[0] + '\nfi'
        script = 'TAG=v1 GITHUB_REPOSITORY=a/b; gh() { echo "$RESPONSE"; return 1; }\n' + probe + '\necho "$state"'
        for response in ('HTTP/2.0 404 Not Found', 'HTTP/2.0 403 Forbidden', 'HTTP/1.1 500 Error',
                         'timeout', 'HTTP/2.0 500 not 404', ''):
            result = subprocess.check_output(['bash', '-euc', script], env={'RESPONSE': response}, text=True)
            self.assertEqual(result.strip(), 'absent' if response.startswith('HTTP/2.0 404') else 'error')

    def test_annotated_and_lightweight_tags(self):
        gate = self.jobs['verify']
        self.assertIn('tag_sha=$(git ls-remote', gate)
        probe = gate[gate.index('tag_sha=$(git ls-remote'):].split('\n          fi')[0]
        script = 'TAG=v1; git() { echo "$REFS"; }\n' + probe
        for extra, expected in [('', 'raw'), ('\npeeled refs/tags/v1^{}', 'peeled')]:
            result = subprocess.check_output(['bash', '-euc', script + '\necho "$tag_sha"'],
                                             env={'REFS': 'raw refs/tags/v1' + extra}, text=True)
            self.assertEqual(result.strip(), expected)

    def test_rc_never_moves_floating_tags(self):
        job = self.jobs['publish']
        self.assertIn('image_tags() {', job)
        func = 'image_tags() {' + job.split('image_tags() {')[1].split('\n          }')[0] + '\n}'
        for prerelease in ('true', 'false'):
            tags = subprocess.check_output(['bash', '-euc', func + '\nimage_tags example'], text=True,
                                           env={'PRERELEASE': prerelease, 'VERSION': '2.0.0',
                                                'SHORT': 'abcdef0', 'SUFFIX': '-mongo'}).splitlines()
            self.assertIn('example:2.0.0-mongo', tags)
            self.assertEqual('example:latest-mongo' in tags, prerelease == 'false')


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

    def test_no_shared_build_cache(self):
        self.assertNotIn('type=gha', self._workflow())
        self.assertNotIn('actions/cache', self._workflow())

    def test_no_shell_template_interpolation(self):
        workflow = self._workflow()
        for line in workflow.splitlines():
            if "${{" in line and ("echo " in line or "git " in line or "gh " in line):
                self.fail(f"template expression in shell command: {line}")

    def test_ci_tag_publish_path_retired(self):
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
        self.assertNotIn("  docker-publish:\n", ci)

    def test_release_runbook_links_stay_inside_docs(self):
        runbook = (ROOT / "docs" / "development" / "release.md").read_text()
        for target in re.findall(r"\]\(([^)]+)\)", runbook):
            if target.startswith(("http://", "https://", "#", "mailto:")):
                continue
            resolved = (ROOT / "docs" / "development" / target.split("#")[0]).resolve()
            self.assertTrue(
                resolved.is_relative_to((ROOT / "docs").resolve()),
                f"relative link escapes docs/: {target}",
            )
        self.assertNotIn("../../CHANGELOG.md", runbook)
        self.assertNotIn("../../SECURITY.md", runbook)
        base = "https://github.com/ianlintner/rust-oauth2-server/blob/main/"
        self.assertIn(f"[Unreleased changes]({base}CHANGELOG.md)", runbook)
        self.assertIn(f"[security policy]({base}SECURITY.md)", runbook)


if __name__ == "__main__":
    unittest.main(verbosity=2)
