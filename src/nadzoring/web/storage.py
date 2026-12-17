"""Atomic persistence helpers for dashboard state files."""

from nadzoring.utils.storage import atomic_write_json, atomic_write_text

__all__: list[str] = ["atomic_write_json", "atomic_write_text"]
