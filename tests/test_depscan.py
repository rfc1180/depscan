"""Unit tests for depscan."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from depscan.cli import main
from depscan.core import (
    _parse_pyproject_fallback,
    discover_manifests,
    scan_go_mod,
    scan_package_json,
    scan_paths,
    scan_pyproject_toml,
    scan_requirements_txt,
)


class TempWorkspaceTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write(self, rel: str, content: str) -> Path:
        target = self.root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return target


class TestPackageJson(TempWorkspaceTestCase):
    def test_clean_package_json_with_lockfile(self) -> None:
        pkg = self.write(
            "package.json",
            json.dumps(
                {
                    "name": "demo",
                    "dependencies": {
                        "express": "^4.19.2",
                        "pinned-git": "git+https://github.com/org/repo.git#v1.2.3",
                        "pinned-sha": "github:org/repo#a1b2c3d",
                    },
                    "devDependencies": {"typescript": "~5.4.0"},
                },
                indent=2,
            ),
        )
        self.write("package-lock.json", "{}")
        findings, errors = scan_package_json(pkg)
        self.assertEqual(errors, [])
        self.assertEqual(findings, [])

    def test_all_package_json_rules(self) -> None:
        pkg = self.write(
            "package.json",
            json.dumps(
                {
                    "name": "risky",
                    "dependencies": {
                        "http-pkg": "http://example.com/pkg.tgz",
                        "unpinned-git": "git+https://github.com/org/repo.git#main",
                        "unpinned-gh": "github:org/repo",
                        "wild": "*",
                        "float": "latest",
                        "local": "file:../shared",
                        "unbounded": ">=1.0.0",
                        "dup": "^1.0.0",
                    },
                    "devDependencies": {
                        "dup": "^1.0.0",
                    },
                },
                indent=2,
            ),
        )
        findings, errors = scan_package_json(pkg, strict=True)
        self.assertEqual(errors, [])
        rules = [f.rule_id for f in findings]
        self.assertEqual(rules.count("DEP001"), 3)
        self.assertEqual(rules.count("DEP002"), 2)
        self.assertEqual(rules.count("DEP003"), 1)
        self.assertEqual(rules.count("DEP004"), 1)
        self.assertEqual(rules.count("DEP005"), 1)
        self.assertEqual(rules.count("DEP006"), 1)

    def test_peer_and_dev_duplicate_is_allowed(self) -> None:
        pkg = self.write(
            "package.json",
            json.dumps(
                {
                    "peerDependencies": {"react": "^18.0.0"},
                    "devDependencies": {"react": "^18.2.0"},
                }
            ),
        )
        self.write("yarn.lock", "")
        findings, _ = scan_package_json(pkg)
        self.assertEqual(findings, [])

    def test_invalid_json_returns_error(self) -> None:
        pkg = self.write("package.json", "{bad json")
        findings, errors = scan_package_json(pkg)
        self.assertEqual(findings, [])
        self.assertEqual(len(errors), 1)


class TestRequirementsTxt(TempWorkspaceTestCase):
    def test_clean_requirements(self) -> None:
        req = self.write(
            "requirements.txt",
            "\n".join(
                [
                    "# comment",
                    "-r other.txt",
                    "requests==2.32.3",
                    "urllib3>=2.0,<3.0",
                    "pkg @ git+https://github.com/org/repo.git@v2.1.0",
                ]
            ),
        )
        findings, errors = scan_requirements_txt(req, strict=True)
        self.assertEqual(errors, [])
        self.assertEqual(findings, [])

    def test_risky_requirements(self) -> None:
        req = self.write(
            "requirements.txt",
            "\n".join(
                [
                    "requests",
                    "flask>=2.0",
                    "Requests==2.31.0",
                    "wildpkg==*",
                    "git+https://github.com/org/repo.git@main",
                    "http://evil.example/pkg.whl",
                    "-e ../localpkg",
                ]
            ),
        )
        findings, errors = scan_requirements_txt(req, strict=True)
        self.assertEqual(errors, [])
        by_rule = {}
        for f in findings:
            by_rule.setdefault(f.rule_id, []).append(f)
        self.assertEqual(len(by_rule.get("DEP001", [])), 2)
        self.assertEqual(len(by_rule.get("DEP002", [])), 1)
        self.assertEqual(len(by_rule.get("DEP003", [])), 2)
        self.assertEqual(len(by_rule.get("DEP004", [])), 1)
        self.assertEqual(len(by_rule.get("DEP005", [])), 1)


class TestPyprojectToml(TempWorkspaceTestCase):
    SAMPLE = """
[project]
name = "sample"
version = "0.1.0"
dependencies = [
  "httpx", # unpinned
  "pydantic>=2.0",
  "tool @ git+https://github.com/org/tool.git@main",
  "local @ file:///tmp/local",
]

[project.optional-dependencies]
dev = [
  "httpx==0.27.0",
  "pytest==*",
]
"""

    def test_pyproject_scan(self) -> None:
        p = self.write("pyproject.toml", self.SAMPLE)
        findings, errors = scan_pyproject_toml(p, strict=True)
        self.assertEqual(errors, [])
        rule_ids = {f.rule_id for f in findings}
        self.assertEqual(rule_ids, {"DEP001", "DEP002", "DEP003", "DEP004", "DEP005"})

    def test_python310_fallback_parser(self) -> None:
        parsed = _parse_pyproject_fallback(self.SAMPLE)
        self.assertEqual(len(parsed["project"]["dependencies"]), 4)
        self.assertEqual(
            parsed["project"]["optional-dependencies"]["dev"],
            ["httpx==0.27.0", "pytest==*"],
        )


class TestGoMod(TempWorkspaceTestCase):
    def test_clean_go_mod_with_go_sum(self) -> None:
        gm = self.write(
            "go.mod",
            "module example.com/app\n\ngo 1.22\n\nrequire (\n\tgolang.org/x/sys v0.20.0\n)\n",
        )
        self.write("go.sum", "golang.org/x/sys v0.20.0 h1:abc=\n")
        findings, errors = scan_go_mod(gm)
        self.assertEqual(errors, [])
        self.assertEqual(findings, [])

    def test_risky_go_mod(self) -> None:
        gm = self.write(
            "go.mod",
            "\n".join(
                [
                    "module example.com/app",
                    "go 1.22",
                    "require (",
                    "  github.com/pkg/errors v0.9.1",
                    "  github.com/pkg/errors v0.9.1",
                    "  example.com/wild latest",
                    ")",
                    "replace example.com/lib => ../lib",
                    "replace example.com/insecure => http://example.com/lib",
                ]
            ),
        )
        findings, errors = scan_go_mod(gm)
        self.assertEqual(errors, [])
        rule_ids = {f.rule_id for f in findings}
        self.assertEqual(rule_ids, {"DEP001", "DEP002", "DEP004", "DEP005", "DEP006"})


class TestDiscoveryAndCli(TempWorkspaceTestCase):
    def test_discover_skips_ignored_dirs(self) -> None:
        self.write("package.json", "{}")
        self.write("node_modules/foo/package.json", "{}")
        self.write(".venv/requirements.txt", "requests\n")
        self.write("sub/requirements-dev.txt", "pytest==8.0.0\n")
        found = discover_manifests([self.root])
        names = [p.relative_to(self.root).as_posix() for p in found]
        self.assertEqual(names, ["package.json", "sub/requirements-dev.txt"])

    def test_cli_exit_codes_and_flags(self) -> None:
        # Only a MEDIUM finding (unpinned requirement)
        req = self.write("requirements.txt", "requests\n")

        out = io.StringIO()
        with redirect_stdout(out):
            rc_default = main(["--no-color", str(req)])
        self.assertEqual(rc_default, 0)
        self.assertIn("DEP003", out.getvalue())

        out = io.StringIO()
        with redirect_stdout(out):
            rc_strict = main(["--strict", "--no-color", str(req)])
        self.assertEqual(rc_strict, 2)

        out = io.StringIO()
        with redirect_stdout(out):
            rc_ignored = main(["--strict", "--ignore", "DEP003", "--json", str(req)])
        self.assertEqual(rc_ignored, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["summary"]["total"], 0)

    def test_cli_high_exits_one_and_unknown_ignore(self) -> None:
        req = self.write("requirements.txt", "pkg==*\n")
        out = io.StringIO()
        with redirect_stdout(out):
            rc = main(["--no-color", str(req)])
        self.assertEqual(rc, 1)

        err = io.StringIO()
        with redirect_stderr(err):
            rc_bad = main(["--ignore", "DEP999", str(req)])
        self.assertEqual(rc_bad, 1)
        self.assertIn("DEP999", err.getvalue())

    def test_scan_paths_missing_path_reports_error(self) -> None:
        result = scan_paths([self.root / "nonexistent.txt"])
        self.assertEqual(len(result.errors), 1)


if __name__ == "__main__":
    unittest.main()
