"""mailcheck.py: Mail Check on the command line.

    python mailcheck.py                            asks for a folder, then rates it (interactive terminal)
    python mailcheck.py data/inbox                 rates every email in a folder
    python mailcheck.py data/inbox/phish-parcel-fee.eml
                                                    shows everything about one email
    python mailcheck.py data/inbox --summary       folder totals only
    python mailcheck.py data/inbox --json          one JSON object, for scripts
    python mailcheck.py data/inbox --report report.html --notes notes.txt
                                                    also writes the audit report: open it in a
                                                    browser and print it to PDF

It reads email files only: it never opens a link or an attachment.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import ui
from analyzer import LEVELS, analyse
from report import write_report

HERE = Path(__file__).resolve().parent
DEFAULT_PATH = Path('data/inbox')
LEVEL_ORDER = [name for _, name in reversed(LEVELS)]
FAIL_SCORES = {'low': 0, 'medium': 20, 'high': 50, 'very-high': 80}


def safe(text: str, size: int = 0) -> str:
    """Text from an email, safe to print: characters that could control the terminal become '?'. With size,
    longer text is cut to size characters, ending in '...'."""
    text = ''.join(ch if ch.isprintable() else '?' for ch in str(text))
    return text[:size - 3] + '...' if size and len(text) > size else text


def score_value(text: str) -> int:
    """argparse type for --min-score: a whole number from 0 to 100."""
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f'{text!r} is not a whole number') from None
    if not 0 <= value <= 100:
        raise argparse.ArgumentTypeError('the score must be from 0 to 100')
    return value


def level_counts(analyses: list) -> dict[str, int]:
    return {name: sum(a.level == name for a in analyses) for name in LEVEL_ORDER}


def summary_line(analyses: list) -> str:
    """The essential result in one line, for --quiet."""
    counts = level_counts(analyses)
    parts = ', '.join(f'{counts[name]} {ui.level(name)}' for name in LEVEL_ORDER)
    genuine = counts['Low']
    phishing = len(analyses) - genuine
    return f'{len(analyses)} emails: {parts} ({genuine} genuine, {phishing} phishing)'


def json_object(analyses: list, shown: list, source: str) -> dict:
    """The --json contract: counts for the whole folder, one object per email that passed --min-score."""
    counts = level_counts(analyses)
    genuine = counts['Low']
    return {
        'tool': 'mail-check',
        'path': source,
        'count': len(shown),
        'summary': {
            'genuine': genuine,
            'low': counts['Low'],
            'medium': counts['Medium'],
            'high': counts['High'],
            'very_high': counts['Very high'],
            'phishing': len(analyses) - genuine,
        },
        'emails': [{
            'file': a.file,
            'score': a.score,
            'level': a.level,
            'subject': a.subject,
            'from': a.sender.address,
            'problems': [f.sign for f in a.findings],
            'reasons': [f.message for f in a.findings],
        } for a in shown],
    }


def show_table(shown: list, analyses: list, source: str, min_score: int = 0):
    counts = level_counts(analyses)
    genuine = counts['Low']
    print(f'Mail Check: {len(analyses)} emails in {source}\n')
    if min_score:
        ui.info(f'Showing {len(shown)} of {len(analyses)} emails scoring {min_score} or more.')
    if shown:
        rows = [(ui.level(a.level), str(a.score), safe(Path(a.file).stem, 26), safe(a.sender.address, 42))
                for a in sorted(shown, key=lambda a: (-a.score, a.file))]
        print(ui.table(('RISK', 'SCORE', 'EMAIL', 'FROM'), rows, aligns=('<', '>', '<', '<')))
    else:
        ui.warn(f'No emails scored {min_score} or more.')
    print()
    print(', '.join(f'{ui.level(name)} {counts[name]}' for name in LEVEL_ORDER)
          + f'  ({genuine} genuine, {len(analyses) - genuine} phishing)')


def show_summary(analyses: list, source: str, compact: bool = False):
    """Folder totals only: no per-email rows."""
    counts = level_counts(analyses)
    genuine = counts['Low']
    title = 'Mail Check demo' if compact else 'Mail Check'
    print(f'{ui.paint(title, "bold")}: {len(analyses)} emails in {source}\n')
    rows = [(ui.level(name), str(counts[name])) for name in LEVEL_ORDER]
    print(ui.table(('RISK', 'COUNT'), rows, aligns=('<', '>')))
    print()
    print(f'{genuine} genuine (Low), {len(analyses) - genuine} phishing (Medium or higher).')
    if compact:
        print(ui.paint('Demo run: no report file was written.', 'dim'))


def show_one(a):
    s = a.sender
    total = sum(f.points for f in {f.sign: f for f in a.findings}.values())
    extra = f' (the signs add up to {total})' if total > a.score else ''
    print(ui.paint(a.file, 'bold'))
    print(f'{"Risk:":<11}{ui.level(a.level)}, {a.score} of 100{extra}')
    print(f'{"Subject:":<11}{safe(a.subject)}')
    print(f'{"From:":<11}{safe(f"{s.name} <{s.address}>" if s.name else s.address)}')
    print(f'{"Reply-To:":<11}{safe(s.reply_domain) or "-"}')
    print(f'{"Bounces:":<11}{safe(s.return_domain) or "-"}')
    print(f'{"Checks:":<11}' + ', '.join(f'{m.upper()} {safe(a.auth.get(m, "none"))}'
                                         for m in ('spf', 'dkim', 'dmarc')))
    for i, hop in enumerate(a.route):
        print(f'{"Route:" if i == 0 else "":<11}{safe(hop)}')
    for i, link in enumerate(a.links[:5]):
        print(f'{"Links:" if i == 0 else "":<11}{safe(link.text, 26)} -> {safe(link.href, 50)}')
    if len(a.links) > 5:
        print(f'{"":<11}and {len(a.links) - 5} more')
    if a.attachments:
        print(f'{"Attached:":<11}{safe(", ".join(a.attachments))}')
    print('Signs:' if a.findings else 'Signs:     none found')
    for f in a.findings:
        print(f'  {ui.paint(f"+{f.points:<4}", "yellow")}{safe(f.message)}')


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='mailcheck.py',
        description='Rate emails (.eml files) for signs of phishing.',
        epilog=('examples:\n'
                '  python mailcheck.py data/inbox\n'
                '  python mailcheck.py data/inbox --json > emails.json\n'
                '  python mailcheck.py data/inbox --summary --fail-level high\n'),
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('path', nargs='?', type=Path,
                        help='an .eml file, or a folder of them (in a terminal, the default is data/inbox)')
    parser.add_argument('--report', type=Path, help='also write the audit report to this HTML file')
    parser.add_argument('--notes', type=Path, help='a text file of your own notes, added to the report')
    parser.add_argument('--json', action='store_true', help='print one JSON object instead of the table')
    parser.add_argument('--summary', action='store_true', help='print only the folder totals, not each email')
    parser.add_argument('--min-score', type=score_value, metavar='N', default=0,
                        help='only show emails scoring at least N (0 to 100)')
    parser.add_argument('--fail-level', choices=tuple(FAIL_SCORES),
                        help='exit 2 if any email is at or above this level: low, medium, high or very-high')
    parser.add_argument('--demo', action='store_true',
                        help='rate the bundled data/inbox and print a compact summary (no report file)')
    parser.add_argument('--quiet', action='store_true', help='suppress decorative output, keep the results')
    parser.add_argument('--no-color', action='store_true', help='never use ANSI colour')
    parser.add_argument('--version', action='version', version=f'{ui.TOOL} {ui.VERSION}')
    return parser


def fail(args, message: str, hint: str) -> int:
    """A friendly one-line error plus a one-line hint; errors never go to stdout in --json mode."""
    ui.error(message, hint=hint, stream=sys.stderr if args.json else sys.stdout)
    return 2


def choose_path(args) -> Path | None:
    """--demo uses the bundled inbox; otherwise ask only when a terminal needs the missing path."""
    if args.demo:
        return HERE / 'data' / 'inbox'
    if args.path is not None:
        return args.path
    if args.json:                       # keep stdout a pure JSON stream, even when the path is missing
        return None
    answer = ui.ask('Folder or .eml file to check', DEFAULT_PATH.as_posix())
    return Path(answer) if answer else None


def main(argv: list[str] | None = None) -> int:
    """The command-line entry point. Returns the exit code; check.py calls this directly."""
    try:
        return _main(argv)
    except BrokenPipeError:             # piping into head is not an error
        return 0
    except KeyboardInterrupt:
        print()
        return 130
    except Exception as err:            # a friendly line instead of a traceback
        ui.error(f'{type(err).__name__}: {err}', hint='run with --help to see the options', stream=sys.stderr)
        return 2


def _main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    ui.configure(no_color=args.no_color, quiet=args.quiet)

    path = choose_path(args)
    if path is None:
        return fail(args, 'No path given.', 'pass a folder or an .eml file, '
                                            'for example: python3 mailcheck.py data/inbox')

    source = DEFAULT_PATH.as_posix() if args.demo else path.as_posix()
    if path.is_dir():
        paths = sorted(path.glob('*.eml'))
        if not paths:
            return fail(args, f'No .eml files found in {source}.', 'put the email files in that folder, '
                                                                   'or point at one .eml file')
    elif path.exists():
        paths = [path]
    else:
        return fail(args, f'No such file or folder: {path}.', 'pass a folder of .eml files or one .eml file, '
                                                              'for example: python3 mailcheck.py data/inbox')

    try:
        analyses = [analyse(p) for p in paths]
    except OSError as err:
        return fail(args, f'Could not read {getattr(err, "filename", path)}: {err.strerror or err}.',
                    'check that the file exists and that you can read it')
    except Exception as err:
        return fail(args, f'{type(err).__name__}: {err}', 'the email may not be a valid .eml file; try another one')

    shown = [a for a in analyses if a.score >= args.min_score]

    if args.json:
        print(json.dumps(json_object(analyses, shown, source), indent=2, ensure_ascii=False))
    elif args.demo:
        show_summary(analyses, source, compact=True)
    elif args.summary:
        show_summary(analyses, source)
    elif args.quiet:
        if path.is_dir():
            print(summary_line(analyses))
        elif shown:
            a = shown[0]
            print(f'{a.file}: {ui.level(a.level)}, {a.score} of 100')
        else:
            ui.warn(f'{analyses[0].file} scored {analyses[0].score}, below {args.min_score}.')
    elif path.is_dir():
        show_table(shown, analyses, source, args.min_score)
    elif shown:
        show_one(shown[0])
    else:
        ui.warn(f'{analyses[0].file} scored {analyses[0].score}, below {args.min_score}.')

    if args.report:
        try:
            notes = args.notes.read_text(encoding='utf-8') if args.notes else ''
            write_report(args.report, analyses, source, notes)
        except OSError as err:
            return fail(args, f'Could not write the report: {err}.', 'choose a folder you can write to')
        if not args.json:
            if args.quiet:
                print(f'Report saved to {args.report}')
            else:
                ui.ok(f'Report saved to {args.report}',
                      hint='open it in a browser and print it to PDF')

    if args.fail_level and any(a.score >= FAIL_SCORES[args.fail_level] for a in analyses):
        return 2
    return 0


if __name__ == '__main__':
    if hasattr(sys.stdout, 'reconfigure'):          # so letters such as the rupee sign print in every terminal
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.exit(main())
