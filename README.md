# depscan

[![CI](https://github.com/rfc1180/depscan/actions/workflows/ci.yml/badge.svg)](https://github.com/rfc1180/depscan/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-dependency offline dependency hygiene & supply-chain linter for `package.json`, `pyproject.toml`, `requirements.txt`, and `go.mod`.

Runs entirely offline using Python 3.10+ stdlib only — no network calls, no API keys, no third-party packages.

## Quick start

```bash
# Run instantly without installing
uvx --from git+https://github.com/rfc1180/depscan depscan

# Or install with pip
pip install git+https://github.com/rfc1180/depscan
depscan
```

## Example output

```text
$ depscan --strict
package.json
  HIGH   DEP001  'internal-ui' uses unpinned git shorthand (default branch) in 'github:acme/ui' :6
  HIGH   DEP002  Wildcard or floating version 'latest' on 'lodash' :7
  MEDIUM DEP004  Duplicate dependency 'typescript' in 'devDependencies' and 'dependencies' :12
  LOW    DEP005  Local path dependency 'shared': 'file:../shared' :8
  LOW    DEP006  Missing lockfile alongside package.json (expected package-lock.json, pnpm-lock.yaml, yarn.lock, or bun.lock) :1

requirements.txt
  MEDIUM DEP003  Unpinned requirement 'requests' has no version constraint :1
  MEDIUM DEP003  Unbounded lower constraint '>=2.0' on 'pydantic' (no upper bound) :2

Scanned 2 manifest(s): 2 high, 3 medium, 2 low
```

## Rules

| Rule | Severity | Description |
| --- | --- | --- |
| `DEP001` | `HIGH` | Insecure `http://` dependency URL or unpinned git branch (`git+https://...@main`, `github:user/repo` without tag/commit SHA) |
| `DEP002` | `HIGH` | Wildcard or `latest` version (`*`, `latest`, `x`, `>=0`) allowing arbitrary breaking or malicious upgrades |
| `DEP003` | `MEDIUM` | Unpinned requirement (bare package name without version constraint, or `>=` without upper bound under `--strict`) |
| `DEP004` | `MEDIUM` | Duplicate dependency across sections (e.g., `dependencies` + `devDependencies`, or duplicate entries in `requirements.txt` / `go.mod`) |
| `DEP005` | `LOW` | Local `file:` / `../` path or local `go.mod` `replace` directive left in manifest |
| `DEP006` | `LOW` | Missing lockfile alongside manifest (`package.json` without `package-lock.json`/`pnpm-lock.yaml`/`yarn.lock`/`bun.lock`, or `go.mod` without `go.sum`) |

## CLI usage

```text
depscan [path...] [options]
```

If no `path` is given, `depscan` recursively discovers supported manifests in the current directory (skipping `.git`, `node_modules`, `.venv`, `vendor`, `dist`, `build`, etc.).

| Flag | Description |
| --- | --- |
| `--json` | Emit machine-readable JSON output |
| `--strict` | Flag unbounded `>=` constraints (`DEP003`) and exit `2` on `MEDIUM`/`LOW` warnings |
| `--ignore RULES` | Ignore rule ID(s), comma-separated or repeated (e.g. `--ignore DEP006`) |
| `--no-color` | Disable ANSI colors (also respects `NO_COLOR`) |
| `--version` | Show version and exit |

### Exit codes

- `0` — clean (or only `MEDIUM`/`LOW` warnings without `--strict`)
- `1` — one or more `HIGH` findings, or invalid input/parse error
- `2` — one or more `MEDIUM`/`LOW` warnings when `--strict` is set (and no `HIGH` findings)

## Related

- [ghacheck](https://github.com/rfc1180/ghacheck) — Offline GitHub Actions workflow security & hygiene linter
- [dockaudit](https://github.com/rfc1180/dockaudit) — Offline Dockerfile & compose security linter
