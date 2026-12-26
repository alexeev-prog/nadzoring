"""Version lockstep tests for the core and optional native packages."""

from __future__ import annotations

import importlib.util
import re
import tomllib
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[1]


def _read(path: Path, pattern: str) -> str:
    match = re.search(pattern, path.read_text(encoding="utf-8"), re.MULTILINE)
    assert match is not None, path
    return match.group(1)


def _load_bump_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("bump_version", ROOT / "scripts" / "bump_version.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_core_and_native_versions_are_lockstep() -> None:
    """Core package, Cargo metadata and native pyproject share one version."""
    core = _read(ROOT / "src" / "nadzoring" / "__init__.py", r'^__version__\s*=\s*"([^"]+)"')
    cargo = _read(ROOT / "native" / "Cargo.toml", r'^version\s*=\s*"([^"]+)"')
    native_pyproject = _read(ROOT / "native" / "pyproject.toml", r'^version\s*=\s*"([^"]+)"')
    assert core == cargo == native_pyproject


def test_core_metadata_does_not_pin_unpublished_native_extra() -> None:
    """The core package must stay resolvable without the optional native wheel."""
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = data["project"]
    assert "nadzoring-native" not in " ".join(project["dependencies"])
    extras = project.get("optional-dependencies", {})
    assert "native" not in extras
    assert all(
        "nadzoring-native" not in requirement
        for requirements in extras.values()
        for requirement in requirements
    )
    uv_lock = (ROOT / "uv.lock").read_text(encoding="utf-8")
    assert 'name = "nadzoring-native"' not in uv_lock


def test_docs_and_code_do_not_reference_removed_native_extra() -> None:
    """User-facing docs and runtime messages point to the separate native package."""
    paths = [
        ROOT / "README.md",
        ROOT / "native" / "README.md",
        *(ROOT / "docs" / "source").rglob("*.rst"),
        *(ROOT / "src" / "nadzoring").rglob("*.py"),
        *(ROOT / "src" / "nadzoring" / "web" / "static").rglob("*.js"),
    ]
    forbidden = "nadzoring" + "[native]"
    offenders = [
        str(path.relative_to(ROOT))
        for path in paths
        if path.is_file() and forbidden in path.read_text(encoding="utf-8")
    ]
    assert offenders == []


def test_bump_version_bootstraps_native_paths() -> None:
    """bump_version helpers exist and dry-run reports the next version."""
    module = _load_bump_module()
    assert module.read_version() == module.read_version(ROOT / "src" / "nadzoring" / "__init__.py")
    assert module.next_version("1.0.0", "patch") == "1.0.1"
    assert module.main(["minor", "--dry-run"]) == 0
    assert module.NATIVE_CARGO_FILE.is_file()
    assert module.NATIVE_PYPROJECT_FILE.is_file()


def test_bump_version_updates_native_metadata_in_lockstep(
    tmp_path: Path,
    monkeypatch,
) -> None:
    """write_native_version updates Cargo and native pyproject versions."""
    module = _load_bump_module()
    cargo = tmp_path / "Cargo.toml"
    native_pyproject = tmp_path / "pyproject.toml"
    cargo.write_text('[package]\nname = "nadzoring-native"\nversion = "1.0.0"\n', encoding="utf-8")
    native_pyproject.write_text('[project]\nname = "nadzoring-native"\nversion = "1.0.0"\n', encoding="utf-8")
    monkeypatch.setattr(module, "NATIVE_CARGO_FILE", cargo)
    monkeypatch.setattr(module, "NATIVE_PYPROJECT_FILE", native_pyproject)
    module.write_native_version("2.5.0")
    assert 'version = "2.5.0"' in cargo.read_text(encoding="utf-8")
    assert 'version = "2.5.0"' in native_pyproject.read_text(encoding="utf-8")
