"""ui.py: a small, shared command-line look for Password Coach.

Standard library only. Colour turns itself off when stdout is not a terminal, when NO_COLOR is set,
or when the caller passes --no-color. --quiet hides decoration but keeps results and errors.

The helpers here only ever receive text, never a password: coach.py is responsible for that.
"""
from __future__ import annotations

import os
import re
import sys

RESET = '\033[0m'
STYLES = {
    'bold': '1',
    'dim': '2',
    'red': '31',
    'green': '32',
    'yellow': '33',
    'blue': '34',
    'magenta': '35',
    'cyan': '36',
}
LEVELS = {'OK': ('green', 'bold'), 'WARN': ('yellow', 'bold'),
          'ERROR': ('red', 'bold'), 'INFO': ('cyan', 'bold')}

_ANSI = re.compile(r'\x1b\[[0-9;]*m')
_state = {'no_color': False, 'quiet': False}


def configure(*, no_color: bool = False, quiet: bool = False) -> None:
    """Apply --no-color and --quiet for this run."""
    _state['no_color'] = no_color
    _state['quiet'] = quiet


def color_enabled(stream=None) -> bool:
    """True only when this stream is a terminal, colour was not refused and NO_COLOR is absent."""
    stream = stream if stream is not None else sys.stdout
    if _state['no_color'] or 'NO_COLOR' in os.environ or os.environ.get('TERM') == 'dumb':
        return False
    isatty = getattr(stream, 'isatty', None)
    return bool(isatty and isatty())


def paint(text: str, *styles: str, stream=None) -> str:
    """Wrap text in ANSI styles when colour is enabled; otherwise return it unchanged."""
    visible = [STYLES[name] for name in styles if name in STYLES]
    if not visible or not color_enabled(stream):
        return text
    return f'\033[{";".join(visible)}m{text}{RESET}'


def visible_len(text: str) -> int:
    """Length as the eye sees it: ANSI escape codes do not count."""
    return len(_ANSI.sub('', text))


def result(text: str = '') -> None:
    """An essential result: printed even under --quiet."""
    print(text, flush=True)


def note(text: str = '') -> None:
    """Decoration or detail that --quiet may hide."""
    if not _state['quiet']:
        print(text, flush=True)


def title(text: str) -> None:
    if not _state['quiet']:
        print(paint(text, 'bold'), flush=True)


def rule(width: int = 64) -> None:
    if not _state['quiet']:
        print(paint('─' * width, 'dim'), flush=True)


def _status(level: str, message: str, *, stream=None, essential: bool = False) -> None:
    stream = stream if stream is not None else sys.stdout
    if _state['quiet'] and not essential and level in ('OK', 'INFO'):
        return
    label = paint(f'{level:<5}', *LEVELS[level], stream=stream)
    print(f'{label} {message}', file=stream, flush=True)


def ok(message: str, *, essential: bool = False) -> None:
    _status('OK', message, essential=essential)


def warn(message: str, *, essential: bool = True) -> None:
    _status('WARN', message, essential=essential)


def info(message: str, *, essential: bool = False) -> None:
    _status('INFO', message, essential=essential)


def error(message: str, hint: str | None = None) -> None:
    """An expected failure: one line plus an optional hint, never a traceback."""
    _status('ERROR', message, stream=sys.stderr, essential=True)
    if hint:
        print(f'      {paint("Hint:", "cyan", "bold", stream=sys.stderr)} {hint}', file=sys.stderr, flush=True)


def table(headers: list[str], rows: list[list[object]], aligns: list[str] | None = None,
          gap: str = '  ', essential: bool = False) -> None:
    """A light, aligned table. Cells may already contain colour: widths ignore ANSI codes."""
    if _state['quiet'] and not essential:
        return
    headers = [str(h) for h in headers]
    rows = [[str(cell) for cell in row] for row in rows]
    aligns = aligns or ['left'] * len(headers)
    widths = [max([visible_len(h)] + [visible_len(row[i]) for row in rows])
              for i, h in enumerate(headers)]

    def cell(value: str, width: int, align: str) -> str:
        padding = ' ' * (width - visible_len(value))
        return padding + value if align == 'right' else value + padding

    print(gap.join(paint(cell(h, widths[i], aligns[i]), 'bold') for i, h in enumerate(headers)),
          flush=True)
    for row in rows:
        print(gap.join(cell(value, widths[i], aligns[i]) for i, value in enumerate(row)).rstrip(),
              flush=True)
