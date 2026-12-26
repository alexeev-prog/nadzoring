"""Fast PyYAML helpers using libyaml C bindings when available."""

from __future__ import annotations

from typing import Any

import yaml

SAFE_DUMPER: Any = getattr(yaml, "CSafeDumper", yaml.SafeDumper)
SAFE_LOADER: Any = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def safe_dump(data: Any) -> str:
    """Dump YAML with the safe C dumper when available, preserving defaults."""
    return str(
        yaml.dump(
            data,
            Dumper=SAFE_DUMPER,
            allow_unicode=True,
            sort_keys=False,
            default_flow_style=False,
        )
    )


def safe_load(text: str) -> Any:
    """Load YAML with the safe C loader when available."""
    return yaml.load(text, Loader=SAFE_LOADER)
