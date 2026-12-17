"""Template lookup and rendering used by pipeline steps."""

from __future__ import annotations

import re
from typing import Any

_TEMPLATE = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")


def lookup(context: Any, raw_path: str) -> Any:
    """Resolve a dotted/indexed path inside a template context.

    Args:
        context: Mapping or sequence root.
        raw_path: Path such as ``steps.0.data[0].hostname`` or ``inputs.host``.

    Returns:
        Resolved value, or ``None`` when any segment is missing.
    """
    parts = [part for part in raw_path.replace("[", ".").replace("]", "").split(".") if part]
    current = context
    for part in parts:
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            return None
    return current


def render_string(text: str, context: dict[str, Any]) -> str:
    """Replace ``{{path}}`` placeholders in one string.

    Args:
        text: Template string.
        context: Template context.

    Returns:
        Rendered string; missing values become empty strings.
    """

    def replacement(match: re.Match[str]) -> str:
        value = lookup(context, match.group(1))
        return "" if value is None else str(value)

    return _TEMPLATE.sub(replacement, text)


def resolve_templates(value: Any, context: dict[str, Any]) -> Any:
    """Resolve template placeholders recursively in a value.

    Templates use ``{{steps.0.data.0.hostname}}`` or named step results such
    as ``{{steps.resolve.data.0.hostname}}``.  The ``inputs`` and
    ``variables`` mappings are also available in the context.

    Args:
        value: String, list, dict or scalar form value.
        context: Template context containing inputs, variables and step results.

    Returns:
        Value with placeholders replaced by string representations.
    """
    if isinstance(value, str):
        return render_string(value, context)
    if isinstance(value, list):
        return [resolve_templates(item, context) for item in value]
    if isinstance(value, dict):
        return {key: resolve_templates(item, context) for key, item in value.items()}
    return value
