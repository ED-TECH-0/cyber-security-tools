"""ui.py: small terminal helpers shared by Port Check.

Standard library only. Colour is switched off automatically when stdout is not a terminal, when the
NO_COLOR environment variable is set, or when the caller passes no_color=True. The rest of the helpers
(status prefixes, a light table and a progress line) work the same way with or without colour.
"""
from __future__ import annotations

import os
import re
import sys

RESET = '\033[0m'
CODES = {
    'bold': '1',
    'dim': '2',
    'red': '31',
    'green': '32',
    'yellow': '33',
    'cyan': '36',
    'grey': '90',
}

# Used only to measure a cell when it may already contain an escape sequence.
_ANSI = re.compile(r'\033\[[0-9;]*m')

STATE_STYLES = {'open': 'green', 'closed': 'grey', 'filtered': 'yellow', 'error': 'red'}
LEVEL_STYLES = {'OK': 'green', 'WARN': 'yellow', 'ERROR': 'red', 'INFO': 'cyan'}


def _wants_colour(stream, no_color: bool) -> bool:
    if no_color or 'NO_COLOR' in os.environ or os.environ.get('TERM') == 'dumb':
        return False
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError):
        return False


def _visible_len(text: str) -> int:
    return len(_ANSI.sub('', text))


class Progress:
    """A single-line progress indicator. It writes only when the stream is a terminal."""

    def __init__(self, stream, total: int, enabled: bool):
        self.stream = stream
        self.total = total
        self.enabled = enabled
        self._width = 0

    def update(self, done: int, total: int | None = None):
        if not self.enabled:
            return
        total = self.total if total is None else total
        text = f'  {done} of {total} ports checked'
        pad = ' ' * max(0, self._width - len(text))
        self.stream.write('\r' + text + pad)
        self.stream.flush()
        self._width = len(text)

    def finish(self):
        if self.enabled and self._width:
            self.stream.write('\r' + ' ' * self._width + '\r')
            self.stream.flush()
            self._width = 0


class UI:
    """Colour, status lines, a light table and a progress line for one output stream."""

    def __init__(self, stream=None, no_color: bool = False, quiet: bool = False):
        self.stream = stream if stream is not None else sys.stdout
        self.quiet = quiet
        self.color = _wants_colour(self.stream, no_color)

    # ------------------------------------------------------------------ text
    def paint(self, text: str, style: str | list[str] | tuple[str, ...] | None) -> str:
        if not self.color or not style:
            return text
        styles = [style] if isinstance(style, str) else list(style)
        codes = [CODES[name] for name in styles if name in CODES]
        if not codes:
            return text
        return f'\033[{";".join(codes)}m{text}{RESET}'

    def say(self, text: str = ''):
        self.stream.write(text + '\n')
        self.stream.flush()

    def heading(self, text: str):
        self.say(self.paint(text, 'bold'))

    # ------------------------------------------------------------------ status
    def status(self, level: str, message: str, hint: str | None = None):
        prefix = self.paint(f'{level:<5}', LEVEL_STYLES.get(level, 'cyan'))
        self.say(f'{prefix} {message}')
        if hint:
            self.say(f'      {self.paint("Hint:", "bold")} {hint}')

    def ok(self, message: str, hint: str | None = None):
        self.status('OK', message, hint)

    def warn(self, message: str, hint: str | None = None):
        self.status('WARN', message, hint)

    def error(self, message: str, hint: str | None = None):
        self.status('ERROR', message, hint)

    def info(self, message: str, hint: str | None = None):
        self.status('INFO', message, hint)

    # ------------------------------------------------------------------ table
    def table(self, headers: list[str], rows: list[list[str]], aligns: list[str] | None = None,
              styles: list[list[str | None]] | None = None):
        """Print a light, aligned table. ``styles`` is one optional style name per row and cell."""
        columns = len(headers)
        aligns = list(aligns or ['left'] * columns)
        rows = [[str(cell) for cell in row] for row in rows]
        widths = [_visible_len(str(header)) for header in headers]
        for row in rows:
            for i, cell in enumerate(row[:columns]):
                widths[i] = max(widths[i], _visible_len(cell))

        def pad(text: str, width: int, align: str) -> str:
            return text.rjust(width) if align == 'right' else text.ljust(width)

        header_cells = [pad(str(headers[i]), widths[i], aligns[i]) for i in range(columns)]
        self.say(self.paint('  '.join(header_cells).rstrip(), 'bold'))
        for index, row in enumerate(rows):
            cells = []
            row_styles = styles[index] if styles is not None and index < len(styles) else []
            for i in range(columns):
                cell = row[i] if i < len(row) else ''
                style = row_styles[i] if i < len(row_styles) else None
                padded = pad(cell, widths[i], aligns[i])
                cells.append(self.paint(padded, style) if style else padded)
            self.say('  '.join(cells).rstrip())

    # ------------------------------------------------------------------ progress
    def progress(self, total: int, enabled: bool = True) -> Progress:
        allowed = enabled and not self.quiet
        try:
            allowed = allowed and bool(self.stream.isatty())
        except (AttributeError, ValueError):
            allowed = False
        return Progress(self.stream, total, allowed)
