"""Safe, side-effect-free condition expressions for pipeline steps."""

from __future__ import annotations

import ast
import re
from collections.abc import Mapping
from functools import lru_cache
from types import MappingProxyType
from typing import Any

from nadzoring.pipeline.templates import lookup

_TOKEN_CACHE_SIZE: int = 512
_SNIPPET_LIMIT: int = 12
_MISSING: object = object()

_TOKEN_RE = re.compile(
    r"""
    (?P<op>==|!=|>=|<=|>|<|\(|\))
    |(?P<template>\{\{\s*[^{}]+?\s*\}\})
    |(?P<string>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')
    |(?P<number>-?(?:0|[1-9]\d*)(?:\.\d+)?)
    |(?P<ident>[A-Za-z_][A-Za-z0-9_.\-\[\]]*)
    """,
    re.VERBOSE,
)

_KEYWORDS: frozenset[str] = frozenset(("and", "or", "not", "in", "contains", "startswith", "endswith"))
_LITERALS: Mapping[str, Any] = MappingProxyType({"true": True, "false": False, "null": None, "none": None})
_COMPARE_OPS: frozenset[str] = frozenset(("==", "!=", ">", ">=", "<", "<="))
_SUPPORTED_COMPARE_KEYWORDS: frozenset[str] = frozenset(("in", "contains", "startswith", "endswith"))


def _literal_token(text: str) -> tuple[str, Any]:
    """Convert a quoted string or numeric literal token."""
    if text[0] in {'"', "'"}:
        try:
            return "literal", ast.literal_eval(text)
        except (SyntaxError, ValueError) as exc:
            raise ValueError("Invalid string literal in condition") from exc
    return "literal", float(text) if "." in text else int(text)


def _word_token(text: str) -> tuple[str, Any]:
    """Classify an identifier, keyword or literal word."""
    lowered = text.lower()
    if lowered in _KEYWORDS:
        return "keyword", lowered
    literal = _LITERALS.get(lowered, _MISSING)
    if literal is not _MISSING:
        return "literal", literal
    return "path", text


def _token_from_match(match: re.Match[str]) -> tuple[str, Any]:
    """Convert one regular-expression match into a typed token."""
    if match.lastgroup == "op":
        return "op", match.group("op")
    if match.lastgroup == "template":
        return "template", match.group("template")[2:-2].strip()
    if match.lastgroup in {"string", "number"}:
        return _literal_token(match.group(0))
    return _word_token(match.group("ident"))


@lru_cache(maxsize=_TOKEN_CACHE_SIZE)
def _tokenize_cached(expression: str) -> tuple[tuple[str, Any], ...]:
    """Tokenize and cache an expression for repeated pipeline evaluation."""
    tokens: list[tuple[str, Any]] = []
    position = 0
    for match in _TOKEN_RE.finditer(expression):
        gap = expression[position:match.start()].strip()
        if gap:
            snippet = repr(gap[:_SNIPPET_LIMIT])
            raise ValueError(f"Unexpected character in condition: {snippet}")
        position = match.end()
        tokens.append(_token_from_match(match))
    remaining = expression[position:].strip()
    if remaining:
        snippet = repr(remaining[:_SNIPPET_LIMIT])
        raise ValueError(f"Unexpected character in condition: {snippet}")
    return tuple(tokens)


def _tokenize(expression: str) -> list[tuple[str, Any]]:
    """Split a condition expression into typed tokens.

    Args:
        expression: Raw condition text.

    Returns:
        List of ``(kind, value)`` tokens.

    Raises:
        ValueError: When an unsupported character or malformed literal occurs.
    """
    return list(_tokenize_cached(expression))


def _contains(container: Any, item: Any) -> bool:
    """Check membership without raising for incompatible types."""
    if container is None:
        return False
    try:
        return bool(item in container)
    except TypeError:
        return False


def _ordered_compare(left: Any, operator: str, right: Any) -> bool:
    """Apply an ordering comparison, treating type mismatches as false."""
    try:
        if operator == ">":
            return bool(left > right)
        if operator == ">=":
            return bool(left >= right)
        if operator == "<":
            return bool(left < right)
        return bool(left <= right)
    except TypeError:
        return False


def _compare_strings(left: Any, operator: str, right: Any) -> bool:
    """Apply a string prefix or suffix comparison."""
    if operator not in {"startswith", "endswith"}:
        return False
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    if operator == "startswith":
        return left.startswith(right)
    return left.endswith(right)


def _compare_membership(left: Any, operator: str, right: Any) -> bool:
    """Apply membership, containment or string comparison operators."""
    if operator == "in":
        return _contains(right, left)
    if operator == "not in":
        return not _contains(right, left)
    if operator == "contains":
        return _contains(left, right)
    return _compare_strings(left, operator, right)


def _compare(left: Any, operator: str, right: Any) -> bool:
    """Apply one comparison operator, treating type mismatches as false."""
    if operator == "==":
        return bool(left == right)
    if operator == "!=":
        return bool(left != right)
    if operator in {">", ">=", "<", "<="}:
        return _ordered_compare(left, operator, right)
    return _compare_membership(left, operator, right)


class _Parser:
    """Recursive-descent parser and evaluator for condition expressions."""

    def __init__(self, tokens: list[tuple[str, Any]], context: dict[str, Any]) -> None:
        self.tokens = tokens
        self.context = context
        self.position = 0

    def parse(self) -> Any:
        """Parse the full token stream.

        Returns:
            Evaluated expression value.

        Raises:
            ValueError: When syntax is invalid or tokens remain.
        """
        if not self.tokens:
            raise ValueError("Condition cannot be empty")
        value = self._parse_or()
        leftover = self._peek()
        if leftover is not None:
            raise ValueError(f"Unexpected token in condition: {leftover[1]!r}")
        return value

    def _peek(self, offset: int = 0) -> tuple[str, Any] | None:
        """Return an upcoming token or ``None`` at end of input."""
        index = self.position + offset
        return self.tokens[index] if index < len(self.tokens) else None

    def _consume(self) -> None:
        """Advance past the current token."""
        self.position += 1

    def _match(self, kind: str, value: Any = None) -> bool:
        """Consume a matching token when present."""
        token = self._peek()
        if token is None or token[0] != kind or (value is not None and token[1] != value):
            return False
        self.position += 1
        return True

    def _parse_or(self) -> Any:
        """Parse ``or`` expressions."""
        left = self._parse_and()
        while self._match("keyword", "or"):
            right = self._parse_and()
            left = bool(left) or bool(right)
        return left

    def _parse_and(self) -> Any:
        """Parse ``and`` expressions."""
        left = self._parse_not()
        while self._match("keyword", "and"):
            right = self._parse_not()
            left = bool(left) and bool(right)
        return left

    def _parse_not(self) -> Any:
        """Parse unary negation."""
        if self._match("keyword", "not"):
            return not bool(self._parse_not())
        return self._parse_comparison()

    def _comparison_operator(self) -> str | None:
        """Consume and return a comparison operator when present."""
        token = self._peek()
        if token is None:
            return None
        if token[0] == "op" and token[1] in _COMPARE_OPS:
            self._consume()
            return str(token[1])
        if token[0] == "keyword" and token[1] in _SUPPORTED_COMPARE_KEYWORDS:
            self._consume()
            return str(token[1])
        if token == ("keyword", "not") and self._peek(1) == ("keyword", "in"):
            self.position += 2
            return "not in"
        return None

    def _parse_comparison(self) -> Any:
        """Parse one optional comparison after a primary value."""
        left = self._parse_primary()
        operator = self._comparison_operator()
        if operator is None:
            return left
        right = self._parse_primary()
        return _compare(left, operator, right)

    def _parse_primary(self) -> Any:
        """Parse parentheses, literals, template paths and identifiers."""
        token = self._peek()
        if token is None:
            raise ValueError("Unexpected end of condition")
        kind, value = token
        if kind == "op" and value == "(":
            self._consume()
            result = self._parse_or()
            if not self._match("op", ")"):
                raise ValueError("Unclosed parenthesis in condition")
            return result
        if kind in {"template", "path"}:
            self._consume()
            return lookup(self.context, str(value))
        if kind == "literal":
            self._consume()
            return value
        raise ValueError(f"Unexpected token in condition: {value!r}")


def validate_condition(expression: str) -> None:
    """Validate condition syntax without a data context.

    Args:
        expression: Condition text to validate.

    Raises:
        ValueError: When the expression is empty or syntactically invalid.
    """
    if not isinstance(expression, str):
        raise TypeError("Condition must be a string")
    _Parser(list(_tokenize_cached(expression)), {}).parse()


def evaluate_condition(expression: str | None, context: dict[str, Any]) -> bool:
    """Evaluate a safe condition expression against a pipeline context.

    Empty or missing expressions are treated as true.

    Args:
        expression: Condition text, or ``None``.
        context: Template context.

    Returns:
        Boolean result of the condition.

    Raises:
        ValueError: When the expression is syntactically invalid.
    """
    if expression is None or not expression.strip():
        return True
    return bool(_Parser(list(_tokenize_cached(expression.strip())), context).parse())
