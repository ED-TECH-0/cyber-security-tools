"""login.py: Login Guard in front of the practice accounts.

    python login.py                                   choose from the interactive menu (on a terminal)
    python login.py --lockout-minutes 1               the same, with 1-minute lockouts to try by hand
    python login.py --replay data/login-events.csv    replay a made-up day of sign-ins through the guard
    python login.py --demo                            quick replay into a temporary log, then summarise it

Each event goes into an audit log as one line. Signing in by hand adds to audit.jsonl; a replay starts a
fresh audit-replay.jsonl, so it gives the same numbers every time. --log chooses another name. This file
is done: your work is in guard.py and audit.py.
"""
from __future__ import annotations

import argparse
import csv
import getpass
import json
import sys
import tempfile
from collections import Counter
from datetime import datetime
from pathlib import Path

sys.dont_write_bytecode = True          # running the tools leaves no __pycache__ behind

from audit import AuditLog, read_events, report, summarise, summary_dict
from guard import FakeClock, LoginGuard, Policy, utc_now
from ui import VERSION, add_output_options, make
from users import UserStore

WRONG = 'Wrong user name or password.'
REFUSED = {
    'locked': 'Too many wrong passwords: this account is locked for another {time}. It unlocks automatically.',
    'ip_blocked': 'Too many wrong passwords from your network: this address is blocked for another {time}. '
                  'It lifts automatically.',
    'wait': 'Too many tries. Wait {time}, then try again.',
}
OUTCOME_KEYS = ('ok', 'wrong', 'locked', 'ip_blocked', 'wait')
HERE = Path(__file__).resolve().parent

EPILOG = """examples:
  python login.py --replay data/login-events.csv
  python login.py --demo
  python login.py --replay data/login-events.csv --json
"""


def human_time(seconds: int) -> str:
    if seconds < 60:
        return f'{seconds} second' + ('' if seconds == 1 else 's')
    minutes = -(-seconds // 60)                     # rounded up: 61 seconds is "2 minutes"
    return f'{minutes} minute' + ('' if minutes == 1 else 's')


def login(store: UserStore, guard: LoginGuard, user: str, ip: str, password: str) -> tuple[str, str]:
    """One sign-in, the way a website would do it: ask the guard first, check the password only if it
    says yes, then tell the guard what happened. Returns (status, message): status is 'ok', 'wrong', or
    the guard's reason for refusing ('locked', 'ip_blocked' or 'wait').
    The message for a wrong password is the same whether or not the account exists, and a refusal is
    decided before the password is checked, so it says nothing about whether the password was right."""
    decision = guard.check(user, ip)
    if not decision.allowed:
        return decision.reason, REFUSED[decision.reason].format(time=human_time(decision.retry_after))
    if store.verify(user, password):
        guard.record_success(user, ip)
        return 'ok', 'Signed in.'
    guard.record_failure(user, ip)
    return 'wrong', WRONG


def replay(path, guard: LoginGuard, clock: FakeClock) -> Counter:
    """Feed each row of a login-events file through the guard at its own time. The file says whether
    each try had the right password (password_ok), so no password is needed or kept."""
    outcomes = Counter()
    with open(path, encoding='utf-8', newline='') as f:
        for row in csv.DictReader(f):
            clock.set(datetime.fromisoformat(row['time']))
            decision = guard.check(row['username'], row['ip'])
            if not decision.allowed:
                outcomes[decision.reason] += 1
            elif row['password_ok'] == 'yes':
                guard.record_success(row['username'], row['ip'])
                outcomes['ok'] += 1
            else:
                guard.record_failure(row['username'], row['ip'])
                outcomes['wrong'] += 1
    return outcomes


def show_replay(path: str, guard: LoginGuard, outcomes: Counter, log: str, console=None) -> None:
    """The replay totals, with the guard's lockouts and blocks, as aligned counters."""
    console = console or make()
    lockouts = sorted(user for user, r in guard.users.items() for _ in range(r.lockouts))
    blocks = sorted(ip for ip, r in guard.ips.items() for _ in range(r.blocks))
    console.result(f'Replayed {sum(outcomes.values()):,} sign-in tries from {Path(path).as_posix()}')
    console.blank()
    for label, key in [('Signed in', 'ok'), ('Wrong password', 'wrong'), ('Refused: account locked', 'locked'),
                       ('Refused: address blocked', 'ip_blocked'), ('Refused: too soon', 'wait')]:
        style = 'green' if key == 'ok' else ('yellow' if key in ('wrong', 'wait') else 'red')
        value = console.paint(f'{outcomes[key]:>6,}', style)
        console.result(f'  {label:<26}{value}')
    lockout_names = ', '.join(console.paint(name, 'yellow') for name in lockouts) or 'none'
    block_names = ', '.join(console.paint(ip, 'red') for ip in blocks) or 'none'
    console.blank()
    console.result(f'  Lockouts   {len(lockouts)}: {lockout_names}')
    console.result(f'  Blocks     {len(blocks)}: {block_names}')
    console.result(f'  Audit log  {log}')


def replay_payload(source, log_path, guard: LoginGuard, outcomes: Counter, summary, mode: str) -> dict:
    """One JSON-ready object: the replay totals and everything audit.summarise() found."""
    return {
        'mode': mode,
        'source': Path(source).as_posix(),
        'audit_log': str(log_path),
        'total': sum(outcomes.values()),
        'totals': {key: outcomes.get(key, 0) for key in OUTCOME_KEYS},
        'lockouts': {user: r.lockouts for user, r in sorted(guard.users.items()) if r.lockouts},
        'blocks': {ip: r.blocks for ip, r in sorted(guard.ips.items()) if r.blocks},
        'summary': summary_dict(summary),
    }


def _replay_errors(source, console, err) -> int:
    """One friendly line and a hint, never a traceback."""
    if isinstance(err, FileNotFoundError):
        console.error(f'Cannot replay: there is no file at {source}.',
                      hint='check the path, or run --demo to use the sample day.')
    elif isinstance(err, OSError):
        console.error(f'Cannot replay {source}: {err.strerror or err}.', hint='check that the file is readable.')
    elif isinstance(err, (KeyError, ValueError)):
        console.error(f'Cannot replay {source}: every row needs time, username, ip and password_ok ({err}).',
                      hint='the first line should be: time,username,ip,password_ok')
    else:
        console.error(f'Cannot replay {source}: {err}.', hint='run --help to see the expected format.')
    return 1


def run_replay(source, log_path, policy, console, as_json: bool = False) -> int:
    if not Path(source).is_file():
        console.error(f'Cannot replay: there is no file at {source}.',
                      hint='check the path, or run --demo to use the sample day.')
        return 1
    clock = FakeClock(utc_now())
    try:
        guard = LoginGuard(policy, clock, AuditLog(log_path, fresh=True))
    except OSError as err:
        console.error(f'Cannot write the audit log at {log_path}: {err.strerror or err}.',
                      hint='choose another path with --log.')
        return 1
    try:
        outcomes = replay(source, guard, clock)
    except (OSError, KeyError, ValueError) as err:
        return _replay_errors(source, console, err)
    try:
        summary = summarise(read_events(log_path))
    except (OSError, json.JSONDecodeError) as err:
        console.error(f'The replay ran, but its audit log could not be read: {err}.',
                      hint='try a different --log path.')
        return 1
    if as_json:
        print(json.dumps(replay_payload(source, log_path, guard, outcomes, summary, 'replay'), indent=2))
        return 0
    show_replay(source, guard, outcomes, log_path, console)
    return 0


def run_demo(policy, console, as_json: bool = False) -> int:
    """Replay the sample day into a temporary log, summarise it, and leave nothing in the repo."""
    source = HERE / 'data' / 'login-events.csv'
    if not source.is_file():
        console.error(f'Cannot run the demo: {source} is missing.', hint='restore the data/ folder.')
        return 1
    try:
        with tempfile.TemporaryDirectory(prefix='login-guard-demo-') as folder:
            log_path = Path(folder) / 'audit-demo.jsonl'
            clock = FakeClock(utc_now())
            guard = LoginGuard(policy, clock, AuditLog(log_path, fresh=True))
            outcomes = replay(source, guard, clock)
            summary = summarise(read_events(log_path))
            if as_json:
                print(json.dumps(replay_payload(source, log_path, guard, outcomes, summary, 'demo'), indent=2))
                return 0
            show_replay(source, guard, outcomes, 'temporary log (removed when this run ends)', console)
            console.blank()
            console.result(report(summary, source.name, colour=console.colours).rstrip('\n'))
    except (OSError, KeyError, ValueError) as err:
        return _replay_errors(source, console, err)
    return 0


def summarise_log(path, console, as_json: bool = False) -> int:
    """The audit summary for one log file, used by the menu and by --json in audit.py."""
    try:
        events = read_events(path)
    except FileNotFoundError:
        console.error(f'There is no audit log at {path}.', hint='run a replay first, or check the path.')
        return 1
    except json.JSONDecodeError:
        console.error(f'{path} has a line that is not JSON: is it an audit log?',
                      hint='open the file and look for a line that was edited by hand.')
        return 1
    except OSError as err:
        console.error(f'Cannot read {path}: {err.strerror or err}.', hint='check that the file is readable.')
        return 1
    summary = summarise(events)
    if as_json:
        print(json.dumps(summary_dict(summary), indent=2))
        return 0
    console.result(report(summary, Path(path).name, colour=console.colours).rstrip('\n'))
    return 0


def by_hand(store: UserStore, guard: LoginGuard, console) -> None:
    console.info('Sign in to a practice account: data/practice-login.txt has one. An empty user name stops.')
    while True:
        try:
            user = console.ask('\nUser name')
        except EOFError:
            return
        if not user:
            return
        try:
            password = getpass.getpass('Password: ')
        except (EOFError, KeyboardInterrupt):
            console.blank()
            return
        status, message = login(store, guard, user, '127.0.0.1', password)
        del password                       # never keep it, never print it
        if status == 'ok':
            console.ok(message)
        elif status in ('locked', 'ip_blocked'):
            console.warn(message)
        else:
            console.warn(message)


def menu(store: UserStore, guard: LoginGuard, policy, console) -> int:
    """The no-argument menu, shown only on a real terminal."""
    while True:
        console.blank()
        console.result(console.paint('Login Guard', 'bold'))
        console.result('  1) Sign in by hand')
        console.result('  2) Replay a day')
        console.result('  3) Run the brute-force demo')
        console.result('  4) Run the spray demo')
        console.result('  5) Summarise an audit log')
        console.result('  6) Quit')
        try:
            choice = console.choose('Choose 1-6', ('1', '2', '3', '4', '5', '6', 'q', 'quit'))
        except (EOFError, KeyboardInterrupt):
            console.blank()
            return 0
        if choice in ('6', 'q', 'quit'):
            return 0
        if choice == '1':
            by_hand(store, guard, console)
        elif choice == '2':
            source = console.ask('CSV to replay', 'data/login-events.csv')
            log = console.ask('Audit log to write', 'audit-replay.jsonl')
            run_replay(source, log, policy, console)
        elif choice == '3':
            import attack                   # imported here so attack.py can import login.py
            attack.main([])
        elif choice == '4':
            import attack
            attack.main(['--spray'])
        elif choice == '5':
            path = console.ask('Audit log to summarise', 'audit-replay.jsonl')
            summarise_log(path, console)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description='Sign in through Login Guard, replay a day of sign-ins, or watch the guard stop an attack.',
        epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--replay', metavar='CSV', help='replay a login-events file, such as data/login-events.csv')
    mode.add_argument('--demo', action='store_true',
                      help='replay data/login-events.csv into a temporary log, then summarise it')
    parser.add_argument('--json', action='store_true',
                        help='with --replay or --demo, print one JSON object and nothing else')
    parser.add_argument('--log', help='the audit log to write (default audit-replay.jsonl for --replay, '
                                      'audit.jsonl by hand)')
    parser.add_argument('--lockout-minutes', type=int, default=Policy().lockout_minutes,
                        help='how long a lockout lasts (default 15)')
    add_output_options(parser, VERSION)
    args = parser.parse_args(argv)
    console = make(args.no_color, args.quiet)

    if args.lockout_minutes < 1:
        console.error('Cannot start: --lockout-minutes must be 1 or more.',
                      hint='try --lockout-minutes 1 for a quick hand test.')
        return 1
    policy = Policy(lockout_minutes=args.lockout_minutes)

    if args.demo:
        return run_demo(policy, console, args.json)
    if args.replay:
        return run_replay(args.replay, args.log or 'audit-replay.jsonl', policy, console, args.json)
    if args.json:
        console.error('--json is only for replay mode.', hint='use --json with --replay CSV or --demo.')
        return 1
    if console.can_prompt():
        guard = LoginGuard(policy, utc_now, AuditLog(args.log or 'audit.jsonl'))
        try:
            return menu(UserStore(), guard, policy, console)
        except (KeyboardInterrupt, EOFError):
            console.blank()
            return 0
    console.error('No action chosen and no terminal for the interactive menu.',
                  hint='use --replay data/login-events.csv, --demo, or --help.')
    return 1


if __name__ == '__main__':
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.exit(main())
