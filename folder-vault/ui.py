"""ui.py: colours, status lines, progress and prompts for Folder Vault (standard library only).

Colour turns itself off when stdout is not a terminal, when NO_COLOR is set, or when --no-color is given.
Every decorative line goes through one UI object, so --quiet can remove it in one place while results and
errors still show. Nothing in this module ever prints a passphrase or a key.
"""
from __future__ import annotations

import os
import sys

TOOL = 'folder-vault'
VERSION = '2.0.0'

_CODES = {
    'OK': '\x1b[32m',
    'WARN': '\x1b[33m',
    'ERROR': '\x1b[31m',
    'INFO': '\x1b[36m',
    'HINT': '\x1b[2m',
    'BOLD': '\x1b[1m',
}
_RESET = '\x1b[0m'


def strip_ansi(text: str) -> str:
    """The same text with every ANSI escape removed (useful for tests and redirected output)."""
    out, i = [], 0
    while i < len(text):
        if text[i] == '\x1b' and i + 1 < len(text) and text[i + 1] == '[':
            end = text.find('m', i)
            if end == -1:
                break
            i = end + 1
        else:
            out.append(text[i])
            i += 1
    return ''.join(out)


def _isatty(stream) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError):
        return False


def colour_default(stream=None) -> bool:
    """Whether colour may be used on this stream: a terminal, NO_COLOR unset, TERM not 'dumb'."""
    stream = stream or sys.stdout
    if 'NO_COLOR' in os.environ:
        return False
    if os.environ.get('TERM', '').lower() == 'dumb':
        return False
    return _isatty(stream)


def interactive() -> bool:
    """True only in a real terminal: prompts never run under check.py, a pipe or a redirection."""
    return _isatty(sys.stdin)


class UI:
    """One place for every line the command prints.

    color=None asks the terminal; color=False is --no-color or --json. quiet keeps results and errors and
    drops the decoration. Nothing here writes to stderr, so the output of a single command stays together.
    """

    def __init__(self, *, color=None, quiet: bool = False, stream=None):
        self.stream = stream or sys.stdout
        self.quiet = bool(quiet)
        self.color = colour_default(self.stream) if color is None else bool(color)
        self.tty = _isatty(self.stream)

    # ------------------------------------------------------------------ colour and plain lines
    def paint(self, text: str, code: str) -> str:
        if not self.color:
            return text
        return f'{_CODES.get(code, "")}{text}{_RESET}'

    def write(self, text: str = '') -> None:
        print(text, file=self.stream)

    # ------------------------------------------------------------------ status lines
    def status(self, kind: str, text: str) -> None:
        self.write(f'{self.paint(f"{kind:<6}", kind)}{text}')

    def ok(self, text: str) -> None:
        self.status('OK', text)

    def warn(self, text: str) -> None:
        self.status('WARN', text)

    def error(self, text: str) -> None:
        self.status('ERROR', text)

    def info(self, text: str) -> None:
        """Decorative information: shown unless --quiet."""
        if not self.quiet:
            self.status('INFO', text)

    def detail(self, text: str) -> None:
        """An indented detail line, such as one changed file: shown unless --quiet."""
        if not self.quiet:
            self.write(text)

    def hint(self, text: str) -> None:
        """A one-line hint under an error; kept even with --quiet, because it says what to do next."""
        self.write(self.paint(f'     hint: {text}', 'HINT'))

    # ------------------------------------------------------------------ progress
    def progress(self, verb: str, total: int = 0) -> 'Progress':
        return Progress(self, verb, total)

    # ------------------------------------------------------------------ asking (a real terminal only)
    def ask(self, prompt: str, default: str = '') -> str:
        if not interactive():
            raise ValueError('there is no terminal to ask at: give the value on the command line')
        try:
            text = input(prompt)
        except EOFError:
            raise ValueError('input ended before an answer was given') from None
        text = text.strip()
        return text if text else default

    # ------------------------------------------------------------------ a small table
    def table(self, headers, rows) -> None:
        if self.quiet:
            return
        rows = [[str(cell) for cell in row] for row in rows]
        widths = [max([len(str(headers[i]))] + [len(row[i]) for row in rows]) for i in range(len(headers))]
        self.write('  ' + '  '.join(str(headers[i]).ljust(widths[i]) for i in range(len(headers))).rstrip())
        self.write('  ' + '  '.join('-' * widths[i] for i in range(len(headers))).rstrip())
        for row in rows:
            self.write('  ' + '  '.join(row[i].ljust(widths[i]) for i in range(len(row))).rstrip())


class Progress:
    """A light one-line progress bar, only on a terminal and never with --quiet."""

    WIDTH = 24

    def __init__(self, ui: UI, verb: str, total: int = 0):
        self.ui = ui
        self.verb = verb
        self.total = max(int(total or 0), 0)
        self.last = -1
        self.active = ui.tty and not ui.quiet

    def update(self, done, total=None) -> None:
        if total is not None:
            self.total = max(int(total), 0)
        if not self.active or self.total <= 0:
            return
        done = min(max(int(done), 0), self.total)
        if done == self.last:
            return
        self.last = done
        filled = int(self.WIDTH * done / self.total)
        bar = '#' * filled + '-' * (self.WIDTH - filled)
        try:
            self.ui.stream.write(f'\r  {self.verb} [{bar}] {done}/{self.total}')
            self.ui.stream.flush()
        except (OSError, ValueError):
            self.active = False

    def close(self) -> None:
        if not self.active:
            return
        try:
            self.ui.stream.write('\r' + ' ' * 80 + '\r')
            self.ui.stream.flush()
        except (OSError, ValueError):
            pass
        self.active = False
