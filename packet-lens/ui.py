"""ui.py: small terminal helpers shared by Packet Lens.

Standard library only. Colour turns itself off when the output is not a terminal, when NO_COLOR is set in
the environment, or when the caller passes color=False (the --no-color flag). Status prefixes and the
table helper are deliberately plain so that a log file stays readable without escape codes.

    ui = UI()
    print(ui.ok('196 packets read'))
    print(ui.warn('one packet was cut short'))
    print(ui.error('cannot read that file'))
    for line in ui.table(['File', 'Packets'], [['office.pcap', '196']], ['<', '>']):
        print(line)
"""
from __future__ import annotations

import os
import re
import sys

RESET = '\033[0m'
ANSI = re.compile(r'\x1b\[[0-9;]*m')
STYLES = {
    'bold': '\033[1m',
    'dim': '\033[2m',
    'red': '\033[31m',
    'green': '\033[32m',
    'yellow': '\033[33m',
    'blue': '\033[34m',
    'magenta': '\033[35m',
    'cyan': '\033[36m',
    'grey': '\033[90m',
}
LEVELS = {
    'ok': ('OK', 'green'),
    'warn': ('WARN', 'yellow'),
    'error': ('ERROR', 'red'),
    'info': ('INFO', 'cyan'),
}


def colour_enabled(stream=None) -> bool:
    """True only when colour is safe: a terminal, NO_COLOR unset, and TERM not 'dumb'."""
    stream = sys.stdout if stream is None else stream
    if os.environ.get('NO_COLOR'):
        return False
    if os.environ.get('TERM', '').lower() == 'dumb':
        return False
    try:
        return bool(stream.isatty())
    except (AttributeError, OSError, ValueError):
        return False


def strip_ansi(text: str) -> str:
    """Remove ANSI colour codes, for a plain log file."""
    return ANSI.sub('', text)


class UI:
    """Colour, status prefixes and a light table, for one run of a tool."""

    def __init__(self, color: bool | None = None, quiet: bool = False):
        # color=None means "decide automatically"; True/False force it.
        self.color = colour_enabled() if color is None else bool(color)
        self.quiet = bool(quiet)

    # ------------------------------------------------------------------ colour
    def paint(self, text: str, style: str | None = None) -> str:
        """Wrap text in one style, or return it untouched when colour is off."""
        if not self.color or not style or not text:
            return text
        code = STYLES.get(style)
        return f'{code}{text}{RESET}' if code else text

    def bold(self, text: str) -> str:
        return self.paint(text, 'bold')

    def dim(self, text: str) -> str:
        return self.paint(text, 'dim')

    # ------------------------------------------------------------------ status
    def status(self, level: str, text: str = '') -> str:
        """One status line: a coloured 5-wide prefix (OK/WARN/ERROR/INFO) and the message."""
        tag, style = LEVELS[level]
        return f'{self.paint(f"{tag:<5}", style)} {text}'.rstrip()

    def ok(self, text: str = '') -> str:
        return self.status('ok', text)

    def warn(self, text: str = '') -> str:
        return self.status('warn', text)

    def error(self, text: str = '') -> str:
        return self.status('error', text)

    def info(self, text: str = '') -> str:
        return self.status('info', text)

    # ------------------------------------------------------------------ table
    def table(self, headers, rows, aligns=None) -> list[str]:
        """Lay values out in aligned columns. aligns is one of '<', '>' or '^' per column."""
        headers = [str(h) for h in headers]
        rows = [[str(cell) for cell in row] for row in rows]
        if not headers:
            return []
        lines = [headers] + rows
        width = [max(len(line[i]) for line in lines) for i in range(len(headers))]
        aligns = list(aligns or ['<' for _ in headers])
        out = []
        for line in lines:
            cells = []
            for i, cell in enumerate(line):
                align = aligns[i] if i < len(aligns) else '<'
                cells.append(f'{cell:{align}{width[i]}}')
            out.append('  '.join(cells).rstrip())
        return out
