"""Optional terminal backends with a shared, plain-text command history."""

import builtins
from collections.abc import Callable, Generator
from contextlib import contextmanager
from functools import partial
from importlib import import_module
from pathlib import Path
from typing import Any

import click

from nadzoring.shell.completion import complete_line

_HISTORY_FILE_MODE: int = 0o600


def _complete(command: click.Group, readline: Any, text: str, state: int) -> str | None:
    """Return one readline completion value for the Click command tree."""
    values, incomplete = complete_line(command, readline.get_line_buffer()[: readline.get_endidx()])
    prefix = text[: len(text) - len(incomplete)]
    return prefix + values[state] if state < len(values) else None


def _read_and_save(read_line: Callable[[], str], path: Path) -> str:
    """Read one line and append non-empty commands to the history file."""
    line = read_line()
    if line.strip():
        try:
            path.touch(mode=_HISTORY_FILE_MODE, exist_ok=True)
            with path.open("a", encoding="utf-8") as stream:
                stream.write(f"{line}\n")
        except OSError as error:
            click.echo(f"Warning: cannot save shell history: {error}", err=True)
    return line


def _load_history(path: Path) -> list[str]:
    """Read history without making an inaccessible home directory fatal."""
    try:
        return path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    except (OSError, UnicodeError) as error:
        click.echo(f"Warning: cannot read shell history: {error}", err=True)
        return []


@contextmanager
def _fallback_input(command: click.Group, history: list[str]) -> Generator[Callable[[], str]]:
    """Configure readline when available, otherwise use bare input."""
    try:
        readline = import_module("readline")
    except ImportError:
        yield lambda: builtins.input("nadzoring> ")
        return
    previous = readline.get_completer()
    delimiters = readline.get_completer_delims()
    saved_history = [readline.get_history_item(index) for index in range(1, readline.get_current_history_length() + 1)]
    readline.clear_history()
    for line in history:
        readline.add_history(line)
    readline.set_completer(partial(_complete, command, readline))
    readline.set_completer_delims(" \t\n")
    readline.parse_and_bind("bind ^I rl_complete" if "libedit" in (readline.__doc__ or "") else "tab: complete")
    try:
        yield lambda: builtins.input("nadzoring> ")
    finally:
        readline.set_completer(previous)
        readline.set_completer_delims(delimiters)
        readline.clear_history()
        for line in saved_history:
            readline.add_history(line)


@contextmanager
def shell_input(command: click.Group) -> Generator[Callable[[], str]]:
    """Provide a line reader with completion and persistent history.

    Args:
        command: Root Click group used for completion.

    Yields:
        A callable prompting for the next command line.
    """
    path = Path.home() / ".nadzoring_history"
    history = _load_history(path)
    try:
        toolkit = import_module("nadzoring.shell.toolkit")
    except ImportError:
        backend = _fallback_input(command, history)
    else:
        backend = toolkit.toolkit_input(command, history)
    with backend as read_line:
        yield lambda: _read_and_save(read_line, path)
