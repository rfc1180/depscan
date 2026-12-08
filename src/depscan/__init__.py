"""depscan: Zero-dependency offline dependency hygiene & supply-chain linter."""

from .core import Finding, RULES, ScanResult, discover_manifests, scan_path, scan_paths

__version__ = "0.1.0"
__all__ = [
    "Finding",
    "RULES",
    "ScanResult",
    "__version__",
    "discover_manifests",
    "scan_path",
    "scan_paths",
]
