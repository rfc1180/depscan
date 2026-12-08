"""Core manifest discovery, parsers, and supply-chain hygiene rules."""

from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable, Sequence

try:  # Python 3.11+
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

RULES: dict[str, tuple[str, str]] = {
    "DEP001": ("HIGH", "Insecure HTTP URL or unpinned git reference"),
    "DEP002": ("HIGH", "Wildcard or floating 'latest' version constraint"),
    "DEP003": ("MEDIUM", "Unpinned dependency requirement"),
    "DEP004": ("MEDIUM", "Duplicate dependency declaration"),
    "DEP005": ("LOW", "Local path or replace directive left in manifest"),
    "DEP006": ("LOW", "Missing lockfile alongside manifest"),
}

SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules", "__pycache__",
    ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "dist", "build", "vendor", "target", ".next",
})
NODE_LOCKFILES = ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb")
_WILDCARD_VERSIONS = frozenset({
    "", "*", "x", "X", "*.*", "*.*.*", "x.x", "X.X",
    "latest", "next", "canary", ">=0", ">=0.0", ">=0.0.0", "==*",
})
_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
_SEMVER_TAG_RE = re.compile(r"^v?\d+\.\d+(?:\.\d+)?(?:[-+._][0-9A-Za-z._-]+)?$")
_NPM_SHORTHAND_RE = re.compile(r"^(?:(?:github|gitlab|bitbucket):)?[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:#(.*))?$")
_PEP508_NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(.*)$")
_REQ_FILE_RE = re.compile(r"^(?:requirements(?:[-_].+)?|.+[-_]requirements)\.txt$", re.I)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int | None
    dependency: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    files_scanned: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "HIGH")

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "MEDIUM")

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "LOW")

    def to_dict(self) -> dict[str, Any]:
        return {
            "files_scanned": self.files_scanned,
            "summary": {
                "total": len(self.findings),
                "high": self.high_count,
                "medium": self.medium_count,
                "low": self.low_count,
                "errors": len(self.errors),
            },
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
        }


def _norm_py_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _is_pinned_ref(ref: str) -> bool:
    ref = ref.strip()
    return bool(ref and (_HEX_SHA_RE.match(ref) or _SEMVER_TAG_RE.match(ref)))


def _check_git_or_http(spec: str, *, allow_npm_shorthand: bool = False) -> str | None:
    raw = spec.strip()
    lower = raw.lower()
    if lower.startswith(("http://", "git+http://", "git://")):
        return f"insecure unencrypted URL '{raw}'"
    if lower.startswith(("git+https://", "git+ssh://", "ssh://")):
        url_no_frag, _, frag = raw.partition("#")
        scheme_sep = url_no_frag.find("://")
        after_host = url_no_frag.find("/", scheme_sep + 3) if scheme_sep != -1 else -1
        path_part = url_no_frag[after_host:] if after_host != -1 else ""
        ref = path_part.rsplit("@", 1)[1] if "@" in path_part else frag
        if not _is_pinned_ref(ref):
            label = f"'{ref}'" if ref else "default branch"
            return f"unpinned git reference ({label}) in '{raw}'"
    if allow_npm_shorthand and not raw.startswith(("file:", "link:", "portal:", ".", "/", "npm:")):
        m = _NPM_SHORTHAND_RE.match(raw)
        if m and not _is_pinned_ref(m.group(1) or ""):
            label = f"'{m.group(1)}'" if m.group(1) else "default branch"
            return f"unpinned git shorthand ({label}) in '{raw}'"
    return None


def _is_wildcard(spec: str) -> bool:
    compact = re.sub(r"\s+", "", spec.strip()).lower()
    return compact in _WILDCARD_VERSIONS or bool(re.fullmatch(r"(?:==|>=)?(?:\*|x)(?:\.(?:\*|x))*", compact))


def _is_local_path(spec: str) -> bool:
    return spec.strip().startswith(("file:", "link:", "portal:", "./", "../", "/"))


def _has_unbounded_gte(spec: str) -> bool:
    compact = re.sub(r"\s+", "", spec)
    return ">=" in compact and "<" not in compact and "==" not in compact


def _find_line(lines: list[str], needle: str, start: int = 0) -> int | None:
    for idx in range(start, len(lines)):
        if needle in lines[idx]:
            return idx + 1
    return None


def _emit(findings: list[Finding], rule_id: str, file_str: str, line: int | None, dep: str, msg: str) -> None:
    findings.append(Finding(rule_id, RULES[rule_id][0], file_str, line, dep, msg))


def _strip_toml_comment(line: str) -> str:
    in_s = in_d = esc = False
    for i, ch in enumerate(line):
        if esc:
            esc = False
        elif ch == "\\" and in_d:
            esc = True
        elif ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d:
            return line[:i]
    return line


def _extract_toml_strings(array_text: str) -> list[str]:
    return [m.group(1) or m.group(2) for m in re.finditer(r'"([^"\\]*(?:\\.[^"\\]*)*)"|\'([^\']*)\'', array_text)]


def _parse_pyproject_fallback(text: str) -> dict[str, Any]:
    """Minimal stdlib fallback parser for Python 3.10 without tomllib."""
    project: dict[str, Any] = {}
    opt_deps: dict[str, list[str]] = {}
    section = ""
    pending_key: str | None = None
    pending_buf: list[str] = []

    def _store(sec: str, key: str, values: list[str]) -> None:
        if sec == "project" and key == "dependencies":
            project["dependencies"] = values
        elif sec == "project.optional-dependencies":
            opt_deps[key] = values

    for raw_line in text.splitlines():
        line = _strip_toml_comment(raw_line).strip()
        if not line:
            continue
        if pending_key is not None:
            pending_buf.append(line)
            if "]" in line:
                _store(section, pending_key, _extract_toml_strings(" ".join(pending_buf)))
                pending_key, pending_buf = None, []
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
        elif section in ("project", "project.optional-dependencies") and "=" in line:
            key, _, val = line.partition("=")
            key, val = key.strip().strip('"').strip("'"), val.strip()
            if val.startswith("["):
                if "]" in val:
                    _store(section, key, _extract_toml_strings(val))
                else:
                    pending_key, pending_buf = key, [val]

    if opt_deps:
        project["optional-dependencies"] = opt_deps
    return {"project": project}


def _scan_py_requirement(
    req: str, file_str: str, line_no: int | None, strict: bool,
    seen: dict[str, str], section: str, findings: list[Finding],
) -> None:
    req_clean = req.split(";", 1)[0].strip()
    if not req_clean:
        return
    if _is_local_path(req_clean):
        _emit(findings, "DEP005", file_str, line_no, req_clean, f"Local path dependency '{req_clean}'")
        return
    if (url_issue := _check_git_or_http(req_clean)):
        _emit(findings, "DEP001", file_str, line_no, req_clean, f"Dependency uses {url_issue}")
        return

    if "@" in req_clean:
        name_part, _, target = req_clean.partition("@")
        dep_name, target = name_part.split("[", 1)[0].strip(), target.strip()
        norm = _norm_py_name(dep_name) if dep_name else req_clean
        if norm in seen:
            _emit(findings, "DEP004", file_str, line_no, dep_name or req_clean, f"Duplicate dependency '{dep_name}' (already declared in {seen[norm]})")
        else:
            seen[norm] = section
        if _is_local_path(target):
            _emit(findings, "DEP005", file_str, line_no, dep_name, f"Local path URL '{target}' for '{dep_name}'")
        elif (url_issue := _check_git_or_http(target)):
            _emit(findings, "DEP001", file_str, line_no, dep_name, f"'{dep_name}' uses {url_issue}")
        return

    m = _PEP508_NAME_RE.match(req_clean)
    if not m:
        return
    dep_name, spec = m.group(1), m.group(2).strip()
    norm = _norm_py_name(dep_name)
    if norm in seen:
        _emit(findings, "DEP004", file_str, line_no, dep_name, f"Duplicate dependency '{dep_name}' (already declared in {seen[norm]})")
    else:
        seen[norm] = section

    if not spec:
        _emit(findings, "DEP003", file_str, line_no, dep_name, f"Unpinned requirement '{dep_name}' has no version constraint")
    elif _is_wildcard(spec):
        _emit(findings, "DEP002", file_str, line_no, dep_name, f"Wildcard version '{spec}' on '{dep_name}'")
    elif strict and _has_unbounded_gte(spec):
        _emit(findings, "DEP003", file_str, line_no, dep_name, f"Unbounded lower constraint '{spec}' on '{dep_name}' (no upper bound)")


def scan_package_json(path: Path, strict: bool = False) -> tuple[list[Finding], list[str]]:
    file_str, findings = str(path), []
    try:
        text = path.read_text(encoding="utf-8")
        data = json.loads(text)
    except (OSError, json.JSONDecodeError) as exc:
        return [], [f"{file_str}: failed to parse JSON ({exc})"]
    if not isinstance(data, dict):
        return [], [f"{file_str}: expected top-level JSON object"]

    lines = text.splitlines()
    seen: dict[str, str] = {}
    has_install_deps = False

    for sec in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        block = data.get(sec)
        if not isinstance(block, dict):
            continue
        if sec != "peerDependencies" and block:
            has_install_deps = True
        sec_start = (_find_line(lines, f'"{sec}"') or 1) - 1
        for dep, spec in block.items():
            if not isinstance(spec, str):
                continue
            line_no = _find_line(lines, f'"{dep}"', sec_start) or _find_line(lines, f'"{dep}"')
            prev_sec = seen.get(dep)
            if prev_sec is not None:
                if {prev_sec, sec} != {"devDependencies", "peerDependencies"}:
                    _emit(findings, "DEP004", file_str, line_no, dep, f"Duplicate dependency '{dep}' in '{sec}' and '{prev_sec}'")
            else:
                seen[dep] = sec

            if _is_local_path(spec):
                _emit(findings, "DEP005", file_str, line_no, dep, f"Local path dependency '{dep}': '{spec}'")
            elif (url_issue := _check_git_or_http(spec, allow_npm_shorthand=True)):
                _emit(findings, "DEP001", file_str, line_no, dep, f"'{dep}' uses {url_issue}")
            elif _is_wildcard(spec):
                _emit(findings, "DEP002", file_str, line_no, dep, f"Wildcard or floating version '{spec}' on '{dep}'")
            elif strict and _has_unbounded_gte(spec):
                _emit(findings, "DEP003", file_str, line_no, dep, f"Unbounded lower constraint '{spec}' on '{dep}' (no upper bound)")

    if has_install_deps and not any((path.parent / lf).exists() for lf in NODE_LOCKFILES):
        _emit(findings, "DEP006", file_str, 1, "lockfile", "Missing lockfile alongside package.json (expected package-lock.json, pnpm-lock.yaml, yarn.lock, or bun.lock)")
    return findings, []


def scan_requirements_txt(path: Path, strict: bool = False) -> tuple[list[Finding], list[str]]:
    file_str, findings = str(path), []
    try:
        raw_lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return [], [f"{file_str}: failed to read file ({exc})"]

    seen: dict[str, str] = {}
    i = 0
    while i < len(raw_lines):
        line_no = i + 1
        line = raw_lines[i].strip()
        while line.endswith("\\") and i + 1 < len(raw_lines):
            i += 1
            line = line[:-1].strip() + " " + raw_lines[i].strip()
        i += 1
        if not line or line.startswith("#"):
            continue
        if " #" in line:
            line = line.split(" #", 1)[0].strip()
        if not line:
            continue
        if line.startswith(("-e ", "--editable ", "-e=", "--editable=")):
            target = re.sub(r"^(?:-e|--editable)[=\s]+", "", line).strip()
            if _is_local_path(target) or target == ".":
                _emit(findings, "DEP005", file_str, line_no, target, f"Editable local path '{target}' left in requirements")
            elif (url_issue := _check_git_or_http(target)):
                _emit(findings, "DEP001", file_str, line_no, target, f"Editable dependency uses {url_issue}")
            continue
        if line.startswith("-"):
            continue
        req_part = re.split(r"\s+--", line, maxsplit=1)[0].strip()
        if req_part:
            _scan_py_requirement(req_part, file_str, line_no, strict, seen, "requirements", findings)
    return findings, []


def scan_pyproject_toml(path: Path, strict: bool = False) -> tuple[list[Finding], list[str]]:
    file_str, findings = str(path), []
    try:
        text = path.read_text(encoding="utf-8")
        data = tomllib.loads(text) if tomllib is not None else _parse_pyproject_fallback(text)
    except Exception as exc:  # noqa: BLE001
        return [], [f"{file_str}: failed to parse TOML ({exc})"]

    lines = text.splitlines()
    project = data.get("project", {})
    if not isinstance(project, dict):
        return [], []

    seen: dict[str, str] = {}
    for item in project.get("dependencies", []) if isinstance(project.get("dependencies"), list) else []:
        if isinstance(item, str):
            _scan_py_requirement(item, file_str, _find_line(lines, item), strict, seen, "project.dependencies", findings)

    opt_deps = project.get("optional-dependencies", {})
    if isinstance(opt_deps, dict):
        for group, items in opt_deps.items():
            for item in items if isinstance(items, list) else []:
                if isinstance(item, str):
                    _scan_py_requirement(item, file_str, _find_line(lines, item), strict, seen, f"project.optional-dependencies.{group}", findings)
    return findings, []


def scan_go_mod(path: Path, strict: bool = False) -> tuple[list[Finding], list[str]]:  # noqa: ARG001
    file_str, findings = str(path), []
    try:
        raw_lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return [], [f"{file_str}: failed to read file ({exc})"]

    mode: str | None = None
    seen_requires: set[str] = set()
    has_requires = False

    def _handle_require(body: str, line_no: int) -> None:
        nonlocal has_requires
        parts = body.split()
        if len(parts) < 2:
            return
        mod, ver = parts[0], parts[1]
        has_requires = True
        if mod in seen_requires:
            _emit(findings, "DEP004", file_str, line_no, mod, f"Duplicate require entry for '{mod}'")
        else:
            seen_requires.add(mod)
        if _is_wildcard(ver):
            _emit(findings, "DEP002", file_str, line_no, mod, f"Wildcard or floating version '{ver}' on '{mod}'")

    def _handle_replace(body: str, line_no: int) -> None:
        if "=>" not in body:
            return
        left, _, right = body.partition("=>")
        mod = left.strip().split()[0] if left.strip() else "replace"
        target = right.strip().split()[0] if right.strip() else ""
        if target.lower().startswith("http://"):
            _emit(findings, "DEP001", file_str, line_no, mod, f"Insecure HTTP replace target '{target}'")
        elif target.startswith(("./", "../", "/")) or target == ".":
            _emit(findings, "DEP005", file_str, line_no, mod, f"Local replace directive '{mod} => {target}'")

    for idx, raw in enumerate(raw_lines, start=1):
        line = re.sub(r"(?:^|\s)//.*$", "", raw).strip()
        if not line:
            continue
        if mode is not None:
            if line == ")":
                mode = None
            elif mode == "require":
                _handle_require(line, idx)
            elif mode == "replace":
                _handle_replace(line, idx)
        elif re.match(r"^require\s*\($", line):
            mode = "require"
        elif re.match(r"^replace\s*\($", line):
            mode = "replace"
        elif line.startswith("require "):
            _handle_require(line[8:].strip(), idx)
        elif line.startswith("replace "):
            _handle_replace(line[8:].strip(), idx)

    if has_requires and not (path.parent / "go.sum").exists():
        _emit(findings, "DEP006", file_str, 1, "go.sum", "Missing go.sum lockfile alongside go.mod")
    return findings, []


def is_supported_manifest(path: Path) -> bool:
    return path.name in ("package.json", "pyproject.toml", "go.mod") or bool(_REQ_FILE_RE.match(path.name))


def discover_manifests(paths: Sequence[Path]) -> list[Path]:
    found: list[Path] = []
    seen: set[Path] = set()
    for target in (list(paths) if paths else [Path(".")]):
        if target.is_file():
            resolved = target.resolve()
            if resolved not in seen:
                seen.add(resolved)
                found.append(target)
        elif target.is_dir():
            for root, dirs, files in os.walk(target):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for fname in sorted(files):
                    candidate = Path(root) / fname
                    if is_supported_manifest(candidate) and candidate.resolve() not in seen:
                        seen.add(candidate.resolve())
                        found.append(candidate)
    return found


def scan_path(path: Path, strict: bool = False) -> tuple[list[Finding], list[str]]:
    if path.name == "package.json":
        return scan_package_json(path, strict=strict)
    if path.name == "pyproject.toml":
        return scan_pyproject_toml(path, strict=strict)
    if path.name == "go.mod":
        return scan_go_mod(path, strict=strict)
    if _REQ_FILE_RE.match(path.name) or path.name.endswith(".txt"):
        return scan_requirements_txt(path, strict=strict)
    return [], [f"{path}: unsupported manifest format"]


def scan_paths(paths: Sequence[Path], *, strict: bool = False, ignore: Iterable[str] = ()) -> ScanResult:
    ignored = {r.strip().upper() for r in ignore if r.strip()}
    result = ScanResult()
    for missing in (p for p in paths if not p.exists()):
        result.errors.append(f"{missing}: path does not exist")

    existing = [p for p in paths if p.exists()]
    manifests = discover_manifests(existing) if (existing or not paths) else []
    for manifest in manifests:
        result.files_scanned.append(str(manifest))
        findings, errors = scan_path(manifest, strict=strict)
        result.findings.extend(f for f in findings if f.rule_id not in ignored)
        result.errors.extend(errors)
    return result
