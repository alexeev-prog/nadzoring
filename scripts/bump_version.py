"""Bump the single-source package version across Python and native metadata.

The distribution version is read by Hatch from ``src/nadzoring/__init__.py``,
Sphinx imports the same value, and the optional Rust package keeps the same
lockstep version in ``native/Cargo.toml`` and ``native/pyproject.toml``.

    python scripts/bump_version.py 1.0.1
    python scripts/bump_version.py minor
    python scripts/bump_version.py patch --dry-run
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from packaging.version import InvalidVersion, Version

ROOT = Path(__file__).resolve().parents[1]
VERSION_FILE = ROOT / "src" / "nadzoring" / "__init__.py"
VERSION_PATTERN = re.compile(r'^(?P<prefix>__version__\s*=\s*")(?P<version>[^"]+)(?P<suffix>")$', re.MULTILINE)
NATIVE_CARGO_FILE = ROOT / "native" / "Cargo.toml"
NATIVE_PYPROJECT_FILE = ROOT / "native" / "pyproject.toml"
NATIVE_VERSION_PATTERN = re.compile(r'^(?P<prefix>version\s*=\s*")(?P<version>[^"]+)(?P<suffix>")$', re.MULTILINE)
ROOT_PYPROJECT_FILE = ROOT / "pyproject.toml"
EXTRA_NATIVE_PATTERN = re.compile(r'(nadzoring-native==)(?P<version>[^"]+)')


def read_version(path: Path = VERSION_FILE) -> str:
    """Read the current version from the package initializer.

    Args:
        path: Path to the package ``__init__.py``.

    Returns:
        Current version string.

    Raises:
        RuntimeError: When the version assignment is missing.
    """
    match = VERSION_PATTERN.search(path.read_text(encoding="utf-8"))
    if match is None:
        raise RuntimeError(f"No __version__ assignment found in {path}")
    return match.group("version")


def next_version(current: str, requested: str) -> str:
    """Resolve an explicit version or a bump keyword.

    Args:
        current: Current version string.
        requested: Explicit version or ``major`` / ``minor`` / ``patch``.

    Returns:
        New version string.

    Raises:
        ValueError: When the requested version or keyword is invalid.
    """
    parsed = Version(current)
    keyword = requested.lower()
    if keyword == "major":
        candidate = Version(f"{parsed.major + 1}.0.0")
    elif keyword == "minor":
        candidate = Version(f"{parsed.major}.{parsed.minor + 1}.0")
    elif keyword == "patch":
        candidate = Version(f"{parsed.major}.{parsed.minor}.{parsed.micro + 1}")
    else:
        try:
            candidate = Version(requested)
        except InvalidVersion as exc:
            raise ValueError(f"Invalid version: {requested}") from exc
    if candidate <= parsed:
        raise ValueError(f"New version {candidate} must be greater than {parsed}")
    return str(candidate)


def write_version(version: str, path: Path = VERSION_FILE) -> None:
    """Replace the version assignment in the package initializer.

    Args:
        version: New version string.
        path: Path to the package ``__init__.py``.
    """
    text = path.read_text(encoding="utf-8")
    replacement = VERSION_PATTERN.sub(lambda match: f"{match.group('prefix')}{version}{match.group('suffix')}", text)
    path.write_text(replacement, encoding="utf-8")


def write_native_version(version: str) -> None:
    """Keep the native crate, its metadata and the core extra in lockstep."""
    for path in (NATIVE_CARGO_FILE, NATIVE_PYPROJECT_FILE):
        text = path.read_text(encoding="utf-8")
        replacement = NATIVE_VERSION_PATTERN.sub(
            lambda match: f"{match.group('prefix')}{version}{match.group('suffix')}",
            text,
            count=1,
        )
        path.write_text(replacement, encoding="utf-8")
    core = ROOT_PYPROJECT_FILE.read_text(encoding="utf-8")
    updated = EXTRA_NATIVE_PATTERN.sub(lambda match: f"{match.group(1)}{version}", core, count=1)
    ROOT_PYPROJECT_FILE.write_text(updated, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    """Run the version bump command.

    Args:
        argv: Command-line arguments (defaults to ``sys.argv[1:]``).

    Returns:
        Process exit code.
    """
    parser = argparse.ArgumentParser(description="Bump the nadzoring package version.")
    parser.add_argument("version", help="New version or one of: major, minor, patch")
    parser.add_argument("--dry-run", action="store_true", help="Print the new version without writing.")
    args = parser.parse_args(argv)

    current = read_version()
    try:
        updated = next_version(current, args.version)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.dry_run:
        print(f"{current} -> {updated} (dry run)")
        return 0

    write_version(updated)
    write_native_version(updated)
    print(f"{current} -> {updated}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
