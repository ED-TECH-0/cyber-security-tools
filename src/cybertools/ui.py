"""Terminal helpers shared by the launcher.

Colour is opt-in at runtime: it is on only when stdout is a terminal, NO_COLOR
is unset, TERM is not "dumb", and the user (or config) did not ask for plain
text. That keeps piped output and logs free of escape codes.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterable, Sequence

COLOR = False


def set_color(enabled: bool) -> None:
    global COLOR
    COLOR = bool(enabled)


def supports_color(no_color: bool = False, mode: str = "auto") -> bool:
    if no_color or "NO_COLOR" in os.environ or os.environ.get("TERM") == "dumb":
        return False
    if mode == "never":
        return False
    if mode == "always":
        return True
    return sys.stdout.isatty()


def paint(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if COLOR else text


def bold(text: str) -> str:
    return paint("1", text)


def dim(text: str) -> str:
    return paint("2", text)


def green(text: str) -> str:
    return paint("32", text)


def yellow(text: str) -> str:
    return paint("33", text)


def red(text: str) -> str:
    return paint("31", text)


def cyan(text: str) -> str:
    return paint("36", text)


def ok(text: str) -> str:
    return green(text)


def warn(text: str) -> str:
    return yellow(text)


def bad(text: str) -> str:
    return red(text)


def info(text: str) -> str:
    return cyan(text)


def rule(char: str = "-", width: int = 78) -> str:
    return dim(char * width)


def heading(text: str) -> str:
    return bold(text)


def table(headers: Sequence[str], rows: Iterable[Sequence[object]], align: str = "left") -> str:
    """A small aligned text table; values are stringified and never truncated."""
    rows = [[str(cell) for cell in row] for row in rows]
    widths = [len(str(h)) for h in headers]
    for row in rows:
        for index, cell in enumerate(row):
            if index < len(widths):
                widths[index] = max(widths[index], len(cell))
    lines = ["  ".join(str(h).ljust(widths[i]) for i, h in enumerate(headers)).rstrip()]
    lines.append("  ".join("-" * widths[i] for i in range(len(widths))))
    for row in rows:
        cells = [cell.ljust(widths[i]) if i < len(widths) else cell for i, cell in enumerate(row)]
        lines.append("  ".join(cells).rstrip())
    return "\n".join(lines)


def banner(version: str) -> None:
    print()
    print(bold("  Cyber Security Tools") + dim(f"  v{version}"))
    print(dim("  Seven small, self-contained security tools. Run one, or press d for a demo."))
    print()


def status(kind: str, text: str) -> str:
    kind = kind.upper()
    label = {
        "OK": ok("OK"),
        "PASS": ok("PASS"),
        "WARN": warn("WARN"),
        "ERROR": bad("ERROR"),
        "FAIL": bad("FAIL"),
        "INFO": info("INFO"),
    }.get(kind, kind)
    return f"{label} {text}"


def pause(prompt: str = "\n  Press Enter to continue...") -> None:
    try:
        input(dim(prompt))
    except (EOFError, KeyboardInterrupt):
        print()
        raise SystemExit(0)
