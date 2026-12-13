"""coach.py: Password Coach on the command line.

    python coach.py                                   asks for a password (hidden as you type) and rates it
    python coach.py --user asha.k                     the same, and checks the user name is not inside it
    python coach.py --file data/practice-passwords.csv
                                                      rates every practice password in the file
    python coach.py --file data/practice-passwords.csv --report results.csv
                                                      and saves the results, without the passwords, as CSV
    python coach.py --json                            machine-readable output instead of a panel
    python coach.py --demo                            a quick tour on the practice passwords

It never prints, saves or sends a password.
"""
from __future__ import annotations

import argparse
import csv
import getpass
import json
import os
import sys
import tempfile
from pathlib import Path

import ui
from strength import DATA, POLICY, RATES, Report, analyse, time_to_guess

TOOL = 'password-coach'
VERSION = '1.1.0'
PRACTICE = DATA / 'practice-passwords.csv'
PRACTICE_DISPLAY = 'data/practice-passwords.csv'

KINDS = {'word': 'common word', 'sequence': 'sequence', 'repeat': 'repeated character', 'keyboard': 'key row',
         'year': 'year', 'breached': 'breach list', 'brute force': 'random-looking'}
STRENGTH_STYLES = {'Weak': ('red', 'bold'), 'Moderate': ('yellow', 'bold'),
                   'Strong': ('green', 'bold'), 'Exceptional': ('cyan', 'bold')}
REPORT_FIELDS = ['label', 'strength', 'bits', 'simple_meter_bits', 'offline', 'online',
                 'policy_problems', 'made_of']


def describe(report: Report) -> str:
    """The parts in order, by kind and length: common word (8) + year (4) + random-looking (1)."""
    return ' + '.join(f'{KINDS[p.kind]} ({p.end - p.start})' for p in report.parts) or 'nothing'


def strength_label(name: str) -> str:
    return ui.paint(name, *STRENGTH_STYLES.get(name, ('bold',)))


def _policy(min_length: int | None) -> dict:
    return POLICY if min_length is None else {**POLICY, 'min_length': min_length}


def single_payload(report: Report) -> dict:
    """JSON for one password. It holds no password, and no piece of one."""
    return {'tool': TOOL, 'bits': round(report.bits, 1), 'strength': report.strength,
            'breached': report.breached, 'problems': list(report.problems),
            'advice': list(report.advice), 'parts_count': len(report.parts)}


def show(report: Report) -> None:
    """The single-password panel: strength, bits, policy problems and advice."""
    ui.rule()
    ui.ok(f'Strength: {strength_label(report.strength)} ({report.bits:.0f} bits)', essential=True)
    ui.note(f'      A simple meter would say {report.charset_bits:.0f} bits.')
    ui.note(f'      To guess: {time_to_guess(report.bits, RATES["offline"])} offline, '
            f'{time_to_guess(report.bits, RATES["online"])} online with a lockout.')
    ui.note(f'      Made of: {describe(report)}')
    if report.problems:
        count = len(report.problems)
        ui.warn(f'Policy: {count} problem{"s" if count != 1 else ""}', essential=True)
        for problem in report.problems:
            ui.result(f'      - {problem}')
    else:
        ui.ok('Policy: meets every rule', essential=True)
    if report.advice:
        ui.result('Advice:')
        for tip in report.advice:
            ui.result(f'  - {tip}')
    ui.rule()


def load_rows(path: Path) -> list[dict] | None:
    """Read a practice CSV, or print one friendly line and return None."""
    try:
        with open(path, newline='', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            if not reader.fieldnames:
                ui.error(f'Could not read {path}: the file is empty.',
                         'The CSV needs a header: label, password, username.')
                return None
            if 'password' not in reader.fieldnames:
                ui.error(f'Could not read {path}: there is no password column.',
                         'Expected the columns label, password (and usually username).')
                return None
            rows = list(reader)
    except FileNotFoundError:
        ui.error(f'Could not find {path}.', 'Check the path, or try --demo for the practice file.')
        return None
    except IsADirectoryError:
        ui.error(f'{path} is a folder, not a CSV file.', 'Give the path to a .csv file.')
        return None
    except PermissionError:
        ui.error(f'No permission to read {path}.', 'Check the file permissions and try again.')
        return None
    except UnicodeDecodeError:
        ui.error(f'{path} is not valid UTF-8 text.', 'Save the CSV as UTF-8 and try again.')
        return None
    except csv.Error as err:
        ui.error(f'Could not read {path}: {err}.', 'Check the CSV formatting and try again.')
        return None
    except OSError as err:
        ui.error(f'Could not read {path}: {err.strerror or err}.', 'Check the path and try again.')
        return None
    if not rows:
        ui.error(f'{path} has no passwords in it.', 'Add one row per practice password and try again.')
        return None
    return rows


def analyse_rows(rows: list[dict], policy: dict) -> list[dict]:
    """Rate every row. Labels that would echo a password are replaced, so no output can leak one."""
    items = []
    for number, row in enumerate(rows, 1):
        password = row.get('password') or ''
        report = analyse(password, row.get('username') or '', policy)
        label = row.get('label') or f'row {number}'
        if password and password.lower() in label.lower():
            label = f'row {number}'
        items.append({'label': label, 'report': report,
                      'offline': time_to_guess(report.bits, RATES['offline']),
                      'online': time_to_guess(report.bits, RATES['online'])})
    return items


def counts(items: list[dict]) -> dict[str, int]:
    found = {name: 0 for name in ('Weak', 'Moderate', 'Strong', 'Exceptional')}
    for item in items:
        found[item['report'].strength] += 1
    return found


def summary_text(found: dict[str, int]) -> str:
    return ', '.join(f'{number} {name}' for name, number in found.items())


def file_payload(items: list[dict]) -> dict:
    """JSON for a whole file, with no password and no piece of one."""
    found = counts(items)
    return {'tool': TOOL, 'count': len(items),
            'results': [{'label': item['label'], 'bits': round(item['report'].bits, 1),
                         'strength': item['report'].strength, 'breached': item['report'].breached,
                         'problems': list(item['report'].problems),
                         'advice': list(item['report'].advice)} for item in items],
            'summary': {'weak': found['Weak'], 'moderate': found['Moderate'],
                        'strong': found['Strong'], 'exceptional': found['Exceptional'],
                        'breached': sum(item['report'].breached for item in items)}}


def print_json(payload: dict) -> None:
    print(json.dumps(payload, indent=2, ensure_ascii=False), flush=True)


def print_file_table(items: list[dict]) -> None:
    rows = []
    for item in items:
        report = item['report']
        count = len(report.problems)
        policy = 'meets it' if not count else f'{count} problem{"s" if count > 1 else ""}'
        rows.append([item['label'][:24], strength_label(report.strength), f'{report.bits:.0f}',
                     item['offline'], policy])
    ui.table(['Practice password', 'Strength', 'Bits', 'To guess offline', 'Policy'], rows,
             aligns=['left', 'left', 'right', 'left', 'left'])


def write_report(path: Path, items: list[dict]) -> bool:
    try:
        with open(path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=REPORT_FIELDS)
            writer.writeheader()
            for item in items:
                report = item['report']
                writer.writerow({'label': item['label'], 'strength': report.strength,
                                 'bits': round(report.bits, 1),
                                 'simple_meter_bits': round(report.charset_bits, 1),
                                 'offline': item['offline'], 'online': item['online'],
                                 'policy_problems': len(report.problems),
                                 'made_of': describe(report)})
    except OSError as err:
        ui.error(f'Could not save {path}: {err.strerror or err}.', 'Check the folder exists and is writable.')
        return False
    return True


def rate_file(path: Path, report_path: Path | None, policy: dict, as_json: bool) -> int:
    rows = load_rows(path)
    if rows is None:
        return 1
    items = analyse_rows(rows, policy)

    if as_json:
        if report_path and not write_report(report_path, items):
            return 1
        print_json(file_payload(items))
        return 0

    print_file_table(items)
    found = counts(items)
    ui.result(f'\n{len(rows)} passwords: {summary_text(found)}')
    ui.note('Offline: 100 billion guesses a second, about one graphics card against a fast hash.')
    if report_path:
        if not write_report(report_path, items):
            return 1
        ui.ok(f'Saved {len(items)} results to {report_path} (no passwords in it).', essential=True)
    return 0


def demo(policy: dict, as_json: bool) -> int:
    """Rate the practice file and write its CSV report to a temporary folder, never the repo."""
    rows = load_rows(PRACTICE)
    if rows is None:
        return 1
    items = analyse_rows(rows, policy)
    with tempfile.TemporaryDirectory(prefix='password-coach-demo-') as folder:
        report_path = Path(folder) / 'demo-results.csv'
        if not write_report(report_path, items):
            return 1
        if as_json:
            print_json(file_payload(items))
            return 0
        ui.rule()
        ui.title(f'Password Coach demo: {PRACTICE_DISPLAY}')
        ui.rule()
        print_file_table(items)
        found = counts(items)
        ui.result(f'\n{len(items)} passwords: {summary_text(found)}')
        ui.note(f'A CSV report was written to the temporary folder {folder} and discarded '
                '(no passwords in it).')
    return 0


def interactive(user: str | None, policy: dict, as_json: bool) -> int:
    """The no-argument experience: a hidden prompt, a clear panel, then another or quit."""
    if as_json:
        try:
            password = getpass.getpass('Password (nothing shows as you type): ')
        except (EOFError, KeyboardInterrupt):
            print()
            return 1
        if not password:
            ui.error('Nothing typed.', 'Run again and type a password.')
            return 1
        print_json(single_payload(analyse(password, user or '', policy)))
        return 0

    ui.rule()
    ui.title('Password Coach')
    ui.info('Nothing you type shows, and nothing is saved. Ctrl-C quits.')
    ui.rule()
    if user is None:
        try:
            user = input('User name (optional, Enter to skip): ').strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
    while True:
        try:
            password = getpass.getpass('Password (nothing shows as you type): ')
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if not password:
            ui.warn('Nothing typed.')
        else:
            show(analyse(password, user or '', policy))
        try:
            again = input('Check another password? [y/N]: ').strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if again not in ('y', 'yes'):
            ui.info('Done.')
            return 0


def positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError('needs a whole number, such as 12') from None
    if value < 1:
        raise argparse.ArgumentTypeError('must be at least 1 character')
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description='Rate a password the way an attacker would try to guess it.',
        epilog=('Examples:\n'
                '  python coach.py\n'
                '  python coach.py --user asha.k --min-length 16\n'
                '  python coach.py --file data/practice-passwords.csv --report results.csv\n'
                '\nTry python coach.py --demo to see the whole report without typing a password.'),
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--version', action='version', version=f'Password Coach {VERSION}')
    parser.add_argument('--user', default=None,
                        help='your user name: it must not be inside the password')
    parser.add_argument('--file', type=Path,
                        help='a CSV of practice passwords (columns: label, password, username)')
    parser.add_argument('--report', type=Path, help='with --file: save the results (no passwords) as CSV')
    parser.add_argument('--json', action='store_true',
                        help='machine-readable output (never includes a password)')
    parser.add_argument('--min-length', type=positive_int, metavar='N',
                        help=f'override the policy minimum length (default {POLICY["min_length"]})')
    parser.add_argument('--demo', action='store_true',
                        help='rate data/practice-passwords.csv and write its report to a temp folder')
    parser.add_argument('--quiet', '-q', action='store_true',
                        help='hide decoration, keep results and errors')
    parser.add_argument('--no-color', action='store_true', help='turn colour off')
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    ui.configure(no_color=args.no_color, quiet=args.quiet)
    policy = _policy(args.min_length)

    if args.report and not args.file:
        ui.error('--report needs --file.', 'Try: --file data/practice-passwords.csv --report results.csv.')
        return 1
    if args.demo:
        return demo(policy, args.json)
    if args.file:
        return rate_file(args.file, args.report, policy, args.json)
    if not sys.stdin.isatty():
        ui.error('No password to check.',
                 'Run in a terminal, or use --file data/practice-passwords.csv or --demo.')
        return 1
    return interactive(args.user, policy, args.json)


if __name__ == '__main__':
    try:
        raise SystemExit(main(sys.argv[1:]))
    except BrokenPipeError:
        # Piping into head or less is normal: leave quietly instead of printing a traceback.
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        raise SystemExit(0)
