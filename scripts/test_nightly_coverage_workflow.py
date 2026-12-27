"""Regression tests for the nightly coverage workflow's report delivery.

The nightly coverage job used to generate ``coverage/cobertura.xml`` and then
upload it to Codecov with no authentication at all: no ``token``, no
``use_oidc`` and ``fail_ci_if_error: false``. Codecov answered every upload
with ``Token required - not valid tokenless upload``, the action swallowed the
error, and the workflow still reported success. A green nightly run therefore
did not mean the coverage report had reached Codecov.

These tests pin the delivery contract of
``.github/workflows/nightly-coverage.yml`` so the same defect cannot come back
through a future edit:

* the job must be able to authenticate the upload (``id-token: write`` plus
  ``use_oidc: true``, or an explicit ``token`` input),
* a rejected upload must fail the job (``fail_ci_if_error: true``),
* the generated report must be kept as an artifact so a rejected upload can be
  inspected afterwards,
* the timeout must stay generous enough for the instrumented rebuild.

Deliberately dependency-free (no PyYAML): the CI ``security`` job that runs
these workflow guards installs nothing, so the file is parsed with the same
narrow, indentation-aware reader the other workflow guards use.

Run with: python3 scripts/test_nightly_coverage_workflow.py
"""

from __future__ import annotations

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "nightly-coverage.yml"


def strip_comment(line: str) -> str:
    """Drop a trailing `` # comment`` that is not inside quotes."""
    out = []
    quote = None
    for i, ch in enumerate(line):
        if quote:
            out.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in "'\"":
            quote = ch
            out.append(ch)
            continue
        if ch == "#" and (i == 0 or line[i - 1].isspace()):
            break
        out.append(ch)
    return "".join(out).rstrip()


def indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def strip_comments(text: str) -> list[str]:
    return [strip_comment(line) for line in text.splitlines()]


def job_block(name: str) -> list[str]:
    """Return the de-commented lines of the job ``name`` (header included)."""
    lines = strip_comments(WORKFLOW.read_text(encoding="utf-8"))
    start = None
    for idx, line in enumerate(lines):
        if line.strip() == f"{name}:" and indent_of(line) == 2:
            start = idx
            break
    if start is None:
        raise AssertionError(f"job {name!r} not found in {WORKFLOW.name}")
    block = [lines[start]]
    for line in lines[start + 1 :]:
        if line.strip() and indent_of(line) <= 2:
            break
        block.append(line)
    return block


def job_scalar(block: list[str], key: str) -> str:
    """Value of a job-level scalar key such as ``timeout-minutes``."""
    for line in block:
        m = re.match(rf"^    {re.escape(key)}:\s*(.+)$", line)
        if m:
            return m.group(1).strip()
    raise AssertionError(f"job-level key {key!r} not found")


def job_permissions(block: list[str]) -> dict:
    """Parse the job's own ``permissions:`` mapping (not the workflow-level one)."""
    perms = {}
    in_block = False
    for line in block:
        if re.match(r"^    permissions:\s*$", line):
            in_block = True
            continue
        if in_block:
            m = re.match(r"^      ([A-Za-z_-]+):\s*(\S+)$", line)
            if m:
                perms[m.group(1)] = m.group(2).strip("'\"")
                continue
            if line.strip():
                break  # next sibling key
    return perms


def steps(block: list[str]) -> list[list[str]]:
    """Split a job block into per-step line lists (split on ``- `` items)."""
    out = []
    current = None
    for line in block:
        if re.match(r"^      - ", line):
            current = [line]
            out.append(current)
        elif current is not None:
            current.append(line)
    return out


def step_uses(step: list[str]) -> str:
    for line in step:
        m = re.match(r"^\s+(?:- )?uses:\s*(\S+)", line)
        if m:
            return m.group(1)
    return ""


def step_with(step: list[str]) -> dict:
    """Parse the ``with:`` mapping of a step into a dict of strings."""
    out = {}
    in_with = False
    for line in step:
        if re.match(r"^\s+with:\s*$", line):
            in_with = True
            continue
        if in_with:
            m = re.match(r"^\s+([A-Za-z0-9_.-]+):\s*(.*)$", line)
            if m:
                out[m.group(1)] = m.group(2).strip().strip("'\"")
                continue
            if line.strip():
                break
    return out


def step_named(step: list[str]) -> str:
    for line in step:
        m = re.match(r"^\s+(?:- )?name:\s*(.+)$", line)
        if m:
            return m.group(1).strip().strip("'\"")
    return ""


def coverage_steps() -> list[list[str]]:
    return steps(job_block("coverage"))


def find_step(predicate) -> list[str]:
    for step in coverage_steps():
        if predicate(step):
            return step
    raise AssertionError("no matching step in the coverage job")


def codecov_step() -> list[str]:
    return find_step(lambda s: step_uses(s).startswith("codecov/codecov-action@"))


class NightlyCoverageTimeoutTests(unittest.TestCase):
    def test_timeout_allows_the_instrumented_rebuild(self):
        # 40 minutes cancelled the job mid-run most nights; the completed nights
        # ran 29-38 minutes.
        self.assertGreaterEqual(int(job_scalar(job_block("coverage"), "timeout-minutes")), 60)


class NightlyCoverageAuthTests(unittest.TestCase):
    def test_job_declares_id_token_write(self):
        perms = job_permissions(job_block("coverage"))
        self.assertEqual(
            perms.get("id-token"),
            "write",
            "Codecov OIDC upload needs id-token: write on the job",
        )
        self.assertEqual(perms.get("contents"), "read", "the coverage job only reads the repo")

    def test_codecov_upload_is_authenticated(self):
        with_ = step_with(codecov_step())
        has_oidc = with_.get("use_oidc", "").lower() == "true"
        has_token = bool(with_.get("token"))
        self.assertTrue(
            has_oidc or has_token,
            "codecov upload carries neither a token nor use_oidc — tokenless uploads are rejected",
        )
        self.assertFalse(
            has_oidc and has_token,
            "use_oidc: true ignores a token input — set exactly one of the two",
        )

    def test_codecov_upload_fails_the_job_on_error(self):
        with_ = step_with(codecov_step())
        self.assertEqual(
            with_.get("fail_ci_if_error", "").lower(),
            "true",
            "a rejected Codecov upload must fail the job instead of reporting a false green",
        )


class NightlyCoverageArtifactTests(unittest.TestCase):
    def test_coverage_report_is_kept_as_an_artifact(self):
        artifact_steps = [s for s in coverage_steps() if step_uses(s).startswith("actions/upload-artifact@")]
        self.assertTrue(artifact_steps, "the cobertura report must be kept as a run artifact")
        paths = " ".join(step_with(s).get("path", "") for s in artifact_steps)
        self.assertIn("cobertura.xml", paths)

    def test_generate_coverage_writes_the_uploaded_file(self):
        generate = find_step(lambda s: step_named(s) == "Generate Coverage")
        joined = " ".join(generate)
        self.assertIn("./coverage", joined)
        self.assertEqual(step_with(codecov_step()).get("files"), "./coverage/cobertura.xml")


if __name__ == "__main__":
    unittest.main()
