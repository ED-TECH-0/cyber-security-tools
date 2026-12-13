"""ui.py: the small amount of polish File Lock uses on a terminal.

Stdlib only. Colour turns itself off when stdout is not a terminal, when TERM is "dumb", when NO_COLOR is set
in the environment (https://no-color.org/), or when --no-color is passed, so the same commands stay readable
in a pipe, inside check.py and in a CI log.

Nothing here asks for, holds or prints a password.
"""
from __future__ import annotations

import json
import os
import sys

__version__ = '2.0'

RESET = '\033[0m'
STYLES = {
    'ok': '1;32',
    'warn': '1;33',
    'error': '1;31',
    'info': '1;36',
    'bold': '1',
    'dim': '2',
}
LABELS = {'ok': 'OK', 'warn': 'WARN', 'error': 'ERROR', 'info': 'INFO'}


def color_allowed(stream=None, disabled: bool = False) -> bool:
    """True only when colour makes the output easier to read."""
    if disabled or 'NO_COLOR' in os.environ or os.environ.get('TERM') == 'dumb':
        return False
    stream = sys.stdout if stream is None else stream
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError):
        return False


class UI:
    """Print status lines, details, hints and JSON to one stream, with the decoration switches applied."""

    def __init__(self, stream=None, color=None, no_color: bool = False, quiet: bool = False,
                 as_json: bool = False):
        self.stream = sys.stdout if stream is None else stream
        self.color = color_allowed(self.stream, disabled=no_color) if color is None else bool(color)
        self.quiet = quiet
        self.as_json = as_json

    # ------------------------------------------------------------------ low level
    def paint(self, text: str, style: str) -> str:
        if not self.color or style not in STYLES:
            return text
        return f'\033[{STYLES[style]}m{text}{RESET}'

    def line(self, text: str = '') -> None:
        try:
            print(text, file=self.stream)
        except BrokenPipeError:                 # `... | head` closed the pipe: stop quietly
            raise SystemExit(1) from None

    # ------------------------------------------------------------------ status lines
    def status(self, level: str, message: str, essential: bool = True) -> None:
        if self.as_json or (self.quiet and not essential):
            return
        self.line(f'{self.paint(LABELS[level], level)} {message}')

    def ok(self, message: str) -> None:
        self.status('ok', message)

    def warn(self, message: str) -> None:
        self.status('warn', message)

    def error(self, message: str) -> None:
        self.status('error', message)

    def info(self, message: str) -> None:
        self.status('info', message)

    # ------------------------------------------------------------------ decoration
    def detail(self, name: str, message: str) -> None:
        """An indented detail under a result line: hidden by --quiet and by --json."""
        if self.as_json or self.quiet:
            return
        self.line(f'  {self.paint(f"{name:<7}", "dim")}{message}')

    def note(self, message: str) -> None:
        """Faint context, such as "the original is still there": hidden by --quiet and by --json."""
        if self.as_json or self.quiet:
            return
        self.line(self.paint(message, 'dim'))

    def hint(self, message: str | None) -> None:
        """A friendly next step, printed with an error. --quiet leaves it out: quiet means quiet."""
        if self.as_json or self.quiet or not message:
            return
        self.line(f'  {self.paint("hint:", "dim")} {message}')

    def refusal(self, message: str, hint: str | None = None) -> None:
        """A one-line refusal.

        It starts at column 0 on purpose: check.py looks for lines that start with "Cannot unlock:". Only
        the part after the label is coloured, so the line stays greppable even on a colour terminal.
        """
        if self.as_json:
            return
        head, sep, tail = message.partition(':')
        if sep and self.color:
            self.line(head + ':' + self.paint(tail, 'error'))
        else:
            self.line(message)
        self.hint(hint)

    # ------------------------------------------------------------------ machine output
    def json(self, payload: dict) -> None:
        """One JSON object on one line: --json wins over every other decoration."""
        self.line(json.dumps(payload, ensure_ascii=False))
