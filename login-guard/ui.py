"""ui.py: the small terminal layer shared by login.py, audit.py and attack.py.

It has no dependencies beyond the standard library and does one job: keep the output consistent.
Colour is used only when it is safe (a real terminal, no NO_COLOR, and no --no-color), every status line
starts with OK / WARN / ERROR / INFO, and --quiet hides decoration without hiding results or errors.
"""
from __future__ import annotations

import argparse
import os
import sys

VERSION = '1.1.0'

RESET = '\033[0m'
STYLES = {
    'red': '31',
    'green': '32',
    'yellow': '33',
    'blue': '34',
    'magenta': '35',
    'cyan': '36',
    'bold': '1',
    'dim': '2',
}
PREFIXES = {
    'OK': 'green',
    'WARN': 'yellow',
    'ERROR': 'red',
    'INFO': 'cyan',
}


def styled(text: str, style: str | None = None, enabled: bool = True) -> str:
    """text in an ANSI style, or unchanged when colour is off."""
    if not enabled or not style or style not in STYLES:
        return text
    return f'\033[{STYLES[style]}m{text}{RESET}'


def supports_colour(stream=None, no_color: bool = False) -> bool:
    """True only for a terminal that asked for colour: no pipes, no NO_COLOR, no --no-color."""
    stream = stream or sys.stdout
    if no_color or 'NO_COLOR' in os.environ or os.environ.get('TERM') == 'dumb':
        return False
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError):
        return False


def add_output_options(parser: argparse.ArgumentParser, version: str = VERSION) -> None:
    """Add the options every tool in this kit shares."""
    parser.add_argument('--no-color', action='store_true',
                        help='do not use colour, even on a terminal')
    parser.add_argument('--quiet', action='store_true',
                        help='hide decoration, but still print results and errors')
    parser.add_argument('--version', action='version', version=f'%(prog)s {version}')


def make(no_color: bool = False, quiet: bool = False, stream=None, error_stream=None) -> 'UI':
    return UI(no_color=no_color, quiet=quiet, stream=stream, error_stream=error_stream)


class UI:
    """A tiny printer with status prefixes, optional colour and a quiet mode."""

    def __init__(self, no_color: bool = False, quiet: bool = False, stream=None, error_stream=None):
        self.stream = stream or sys.stdout
        self.error_stream = error_stream or sys.stderr
        self.quiet = quiet
        self.colours = supports_colour(self.stream, no_color)

    # -- low level -----------------------------------------------------------------
    def paint(self, text: str, style: str | None = None) -> str:
        return styled(text, style, self.colours)

    def write(self, text: str = '', end: str = '\n', stream=None) -> None:
        target = stream or self.stream
        target.write(text + end)
        target.flush()

    def result(self, text: str = '') -> None:
        """An essential result: never hidden by --quiet."""
        self.write(text)

    def line(self, text: str = '') -> None:
        """Decoration: hidden by --quiet."""
        if not self.quiet:
            self.write(text)

    def blank(self) -> None:
        self.line()

    # -- status lines --------------------------------------------------------------
    def status(self, label: str, message: str, hint: str | None = None, stream=None) -> None:
        colour = PREFIXES.get(label)
        prefix = self.paint(f'{label:<5}', colour)
        target = stream or self.stream
        target.write(f'{prefix} {message}\n')
        if hint:
            target.write(f'      {self.paint("hint:", "dim")} {hint}\n')
        target.flush()

    def ok(self, message: str, hint: str | None = None) -> None:
        self.status('OK', message, hint)

    def info(self, message: str, hint: str | None = None) -> None:
        if not self.quiet:
            self.status('INFO', message, hint)

    def warn(self, message: str, hint: str | None = None) -> None:
        self.status('WARN', message, hint)

    def error(self, message: str, hint: str | None = None) -> None:
        self.status('ERROR', message, hint, stream=self.error_stream)

    # -- interaction ---------------------------------------------------------------
    def can_prompt(self) -> bool:
        """Interactive only on a real terminal, and never from inside check.py."""
        if 'check' in sys.modules and getattr(sys.modules['check'], '__file__', '').endswith('check.py'):
            return False
        try:
            return bool(sys.stdin.isatty())
        except (AttributeError, ValueError):
            return False

    def ask(self, prompt: str, default: str = '') -> str:
        """input() with a default; raises EOFError instead of prompting when not interactive."""
        if not self.can_prompt():
            raise EOFError('no terminal to ask on')
        shown = f'{prompt} [{default}]: ' if default else f'{prompt}: '
        answer = input(shown).strip()
        return answer or default

    def choose(self, prompt: str, options: tuple[str, ...]) -> str:
        """Ask for one of options, repeating until it is given."""
        if not self.can_prompt():
            raise EOFError('no terminal to ask on')
        while True:
            answer = self.ask(prompt).lower()
            if answer in options:
                return answer
            self.warn(f'Please choose one of: {", ".join(options)}')
