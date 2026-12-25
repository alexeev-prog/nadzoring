"""Version lockstep tests for the core and optional native packages."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(path: Path, pattern: str) -> str:
    match = re.search(pattern, path.read_text(encoding="utf-8"), re.MULTILINE)
    assert match is not None, path
    return match.group(1)


def test_core_native_and_extra_versions_are_lockstep() -> None:
    """Core package, Cargo metadata, native pyproject and extra pin share one version."""
    core = _read(ROOT / "src" / "nadzoring" / "__init__.py", r'^__version__\s*=\s*"([^"]+)"')
    cargo = _read(ROOT / "native" / "Cargo.toml", r'^version\s*=\s*"([^"]+)"')
    native_pyproject = _read(ROOT / "native" / "pyproject.toml", r'^version\s*=\s*"([^"]+)"')
    extra = _read(ROOT / "pyproject.toml", r'native\s*=\s*\["nadzoring-native==([^"]+)"\]')
    assert core == cargo == native_pyproject == extra


def test_bump_version_bootstraps_native_paths(tmp_path: Path, monkeypatch) -> None:
    """bump_version helpers exist and dry-run reports the next version."""
    spec = importlib.util.spec_from_file_location("bump_version", ROOT / "scripts" / "bump_version.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.read_version() == module.read_version(ROOT / "src" / "nadzoring" / "__init__.py")
    assert module.next_version("1.0.0", "patch") == "1.0.1"
    assert module.main(["minor", "--dry-run"]) == 0
    assert module.NATIVE_CARGO_FILE.is_file()
    assert module.NATIVE_PYPROJECT_FILE.is_file()
