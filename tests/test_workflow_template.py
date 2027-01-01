"""Offline checks of templates/github-actions/security-scan.yml: pinning, permissions and its own shell logic."""
import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEXT = (ROOT / "templates/github-actions/security-scan.yml").read_text()


def bash():
    """(bash, environment). The template runs on Linux; on Windows use Git Bash, not the WSL launcher in System32."""
    if os.name != "nt":
        return "bash", {"PATH": "/usr/bin:/bin"}
    git = Path(shutil.which("git")).resolve()
    root = next(p for p in git.parents if (p / "bin/bash.exe").is_file())
    return str(root / "bin/bash.exe"), {**os.environ}


def step_script(name):
    """The `run: |` block of the named step."""
    match = re.search(rf"- name: {re.escape(name)}\n(?:        if:.*\n)?        run: \|\n((?:          .*\n|\n)+)", TEXT)
    assert match, f"step not found: {name}"
    return textwrap.dedent(match.group(1))


def run_step(name, files):
    """Run a step's script in a temporary git repository holding `files`; returns (result, the Trivy ignore file)."""
    with tempfile.TemporaryDirectory() as repo, tempfile.TemporaryDirectory() as temp:
        for path, content in files.items():
            target = Path(repo, path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content)
        subprocess.run(["git", "init", "-q", repo], check=True)
        subprocess.run(["git", "-C", repo, "add", "-A"], check=True)
        shell, env = bash()
        result = subprocess.run([shell, "-eo", "pipefail", "-c", step_script(name)], cwd=repo, text=True,
                                capture_output=True, env={**env, "RUNNER_TEMP": temp})
        ignore = Path(temp, "trivyignore")
        return result, ignore.read_text() if ignore.exists() else ""


class WorkflowTemplate(unittest.TestCase):
    def test_actions_and_image_pinned(self):
        uses = re.findall(r"uses:\s*(\S+)", TEXT)
        self.assertTrue(uses)
        for ref in uses:
            self.assertRegex(ref, r"@[0-9a-f]{40}$")
        self.assertRegex(TEXT, r"SEMGREP_IMAGE: semgrep/semgrep@sha256:[0-9a-f]{64}")
        self.assertEqual(TEXT.count("sha256sum -c -"), 2)

    def test_sbom_kept(self):
        self.assertIn("--format cyclonedx", step_script("SBOM"))
        self.assertIn("if-no-files-found: error", TEXT)

    def test_least_privilege(self):
        self.assertIn("\npermissions:\n  contents: read\n", TEXT)
        self.assertEqual(TEXT.count("permissions:"), 1)
        self.assertNotIn("pull_request_target", TEXT)
        self.assertEqual(TEXT.count("actions/checkout@"), TEXT.count("persist-credentials: false"))

    def test_cannot_hide_failures(self):
        self.assertIn("--metrics=off", TEXT)
        for bypass in ("|| true", "continue-on-error", "--exit-zero", "--no-fail", "--exit-code 0"):
            self.assertNotIn(bypass, TEXT)

    def test_only_valid_unexpired_exceptions_apply(self):
        rows = ("CVE-2024-0001\t2999-01-01\tRISK-1\tok\n"
                "CVE-2024-0002\t2000-01-01\tRISK-2\texpired\n"
                "CVE-2024-0003\t2999-01-01\t\tno ticket\n"
                "*\t2999-01-01\tRISK-3\tnot an advisory\n")
        result, ignore = run_step("Apply accepted risks", {".security-exceptions.tsv": rows})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(ignore, "CVE-2024-0001\n")

    def test_lockfiles_required(self):
        passing = {"package.json": "{}", "package-lock.json": "{}", "web/package.json": "{}",
                   "requirements.txt": "# pins\nrequests==2.32.0\n", "pyproject.toml": "[tool.ruff]\n"}
        result, _ = run_step("Require lockfiles", passing)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for files in ({"package.json": "{}"}, {"requirements.txt": "requests>=2\n"},
                      {"pyproject.toml": "[project]\ndependencies = []\n"},
                      {"app/build.gradle": "dependencies {\n}\n"}):
            result, _ = run_step("Require lockfiles", files)
            self.assertEqual(result.returncode, 1, f"{files}: {result.stdout}{result.stderr}")


if __name__ == "__main__":
    unittest.main()
