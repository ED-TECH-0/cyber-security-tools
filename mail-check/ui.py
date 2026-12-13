"""ui.py: tiny standard-library terminal helpers for Mail Check.

Colour is used only when it helps: it is switched off automatically when stdout is not a terminal, when
NO_COLOR is set, or when --no-color is passed.  Status lines always start with OK, WARN, ERROR or INFO so a
page of output can be read quickly, and table() lines up columns even when some cells are coloured.
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

VERSION = '2.0.0'
TOOL = 'Mail Check'

_RESET = '\033[0m'
_ANSI = re.compile(r'\x1b\[[0-9;]*m')
_COLOURS = {
    'bold': '\033[1m',
    'dim': '\033[2m',
    'green': '\033[32m',
    'yellow': '\033[33m',
    'red': '\033[31m',
    'bright_red': '\033[91m',
    'bold_red': '\033[1;31m',
    'cyan': '\033[36m',
}
_LEVEL_COLOURS = {'Low': 'green', 'Medium': 'yellow', 'High': 'bright_red', 'Very high': 'bold_red'}
_PREFIXES = {'ok': ('OK', 'green'), 'warn': ('WARN', 'yellow'),
             'error': ('ERROR', 'red'), 'info': ('INFO', 'cyan')}
_state = {'colour': False, 'quiet': False}


def _colour_is_blocked() -> bool:
    """NO_COLOR (convention: any value, even empty) and a dumb terminal both mean no colour."""
    return 'NO_COLOR' in os.environ or os.environ.get('TERM') == 'dumb'


def supports_colour(stream=None) -> bool:
    stream = stream if stream is not None else sys.stdout
    if _colour_is_blocked():
        return False
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError):
        return False


def configure(*, no_color: bool = False, quiet: bool = False, stream=None) -> None:
    """Set colour and quiet mode for this run. Call once, after parsing the arguments."""
    _state['quiet'] = quiet
    _state['colour'] = not no_color and supports_colour(stream)


def colour_enabled() -> bool:
    return _state['colour']


def is_quiet() -> bool:
    return _state['quiet']


def paint(text, *styles: str) -> str:
    """Colour text when colour is on. styles are names such as 'bold', 'green' or 'bold_red'."""
    text = str(text)
    if not _state['colour'] or not styles:
        return text
    codes = ''.join(_COLOURS.get(style, '') for style in styles)
    return f'{codes}{text}{_RESET}' if codes else text


def visible_len(text: str) -> int:
    """Length on screen: ANSI escape codes take no room."""
    return len(_ANSI.sub('', str(text)))


def level_colour(level: str) -> str:
    return _LEVEL_COLOURS.get(level, '')


def level(text: str) -> str:
    """A risk level with the colours Low green -> Very high red."""
    return paint(text, level_colour(text)) if level_colour(text) else str(text)


def status(kind: str, message: str = '', *, hint: str = '', stream=None) -> None:
    """Print one status line. --quiet hides OK and INFO, but never WARN or ERROR."""
    label, colour = _PREFIXES[kind]
    if _state['quiet'] and kind in ('ok', 'info'):
        return
    out = sys.stdout if stream is None else stream
    mark = paint(label, colour, 'bold')
    out.write(f'{mark}{" " * (5 - len(label))} {message}\n')
    if hint:
        out.write(f'      hint: {hint}\n')
    out.flush()


def ok(message: str, **kwargs) -> None:
    status('ok', message, **kwargs)


def warn(message: str, **kwargs) -> None:
    status('warn', message, **kwargs)


def error(message: str, **kwargs) -> None:
    status('error', message, **kwargs)


def info(message: str, **kwargs) -> None:
    status('info', message, **kwargs)


def table(headers, rows, aligns=None, *, rule: bool = True) -> str:
    """A light text table. headers and rows are sequences; aligns uses '<' (left) and '>' (right).

    Cells may already contain colour codes: widths are measured on the visible text only.
    """
    headers = [str(h) for h in headers]
    rows = [[str(cell) for cell in row] for row in rows]
    columns = len(headers)
    aligns = list(aligns or ['<'] * columns)
    if len(aligns) != columns:
        raise ValueError('one alignment per column is needed')
    widths = []
    for i in range(columns):
        widths.append(max([visible_len(headers[i])] + [visible_len(row[i]) for row in rows]))

    def cell(value: str, width: int, align: str) -> str:
        gap = ' ' * (width - visible_len(value))
        return value + gap if align != '>' else gap + value

    header = '  '.join(cell(headers[i], widths[i], aligns[i]) for i in range(columns))
    lines = [paint(header, 'bold')]
    if rule:
        lines.append(paint('-' * visible_len(header), 'dim'))
    lines.extend('  '.join(cell(row[i], widths[i], aligns[i]) for i in range(columns)) for row in rows)
    return '\n'.join(line.rstrip() for line in lines)


def in_checker() -> bool:
    """True when this code was imported by the task's check.py (or by pytest): never prompt then."""
    name = Path(sys.argv[0]).name if sys.argv else ''
    return name in {'check.py', 'pytest'} or os.environ.get('MAILCHECK_NO_PROMPT') == '1'


def ask(prompt: str, default: str = '') -> str | None:
    """Ask only in an interactive terminal. Returns None when no prompt may be shown."""
    if not sys.stdin.isatty() or in_checker():
        return None
    label = f'{prompt} [{default}]: ' if default else f'{prompt}: '
    try:
        answer = input(label).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return None
    return answer or default
