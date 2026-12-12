"""audit.py: the security audit log, and the summary an administrator reads.

Each event is one line of JSON (the JSON Lines format): easy to add to, easy to search, and safe from user
names that contain line breaks.

    python audit.py audit.jsonl                          print the summary of a log
    python audit.py audit.jsonl --out audit-summary.txt  print it, and save it to a file too

Done for you: NullLog, utc_text(), read_events() and the printing. Yours: TODO 5 (write) and TODO 6
(summarise). Run "python check.py" after each one.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

MAX_TEXT = 100      # longer text is cut, so one huge user name cannot flood the log


def utc_text(when: datetime) -> str:
    """A time as UTC text, such as 2026-11-18T03:42:00Z: logs from servers in different places agree."""
    return when.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


class NullLog:
    """A log that keeps nothing, for a guard made without one."""

    def write(self, time: datetime, event: str, **fields) -> dict:
        return {}


class AuditLog:
    def __init__(self, path, fresh: bool = False):
        """The log at path. fresh=True empties it first, so the practice runs give the guide's numbers."""
        self.path = Path(path)
        if fresh:
            self.path.write_text('', encoding='utf-8')

    # -------------------------------------------------------------------------- TODO 5: write an event
    def write(self, time: datetime, event: str, **fields) -> dict:
        """Add one event to the end of the file as one line of JSON, and return the dict written.
        - The dict is {'time': utc_text(time), 'event': event}, then the fields in the order given.
        - A field that holds a datetime is written with utc_text() too; text longer than MAX_TEXT
          characters is cut to MAX_TEXT.
        - A field whose name contains 'pass' (password, passphrase ...) raises ValueError, and nothing is
          written: a log must never hold a password, not even by mistake.
        - json.dumps(record) with its default ensure_ascii=True writes every character outside ASCII as
          an escape such as \\u2028, so no user name can break the line in two, however it is read.
        Open the file with encoding='utf-8' in 'a' (append) mode and write the line with '\\n' after it."""
        for name in fields:
            if 'pass' in name.lower():
                raise ValueError(f'a field named {name!r} may not go in the audit log')
        record = {'time': utc_text(time), 'event': event}
        for name, value in fields.items():
            if isinstance(value, datetime):
                value = utc_text(value)
            elif isinstance(value, str) and len(value) > MAX_TEXT:
                value = value[:MAX_TEXT]
            record[name] = value
        with self.path.open('a', encoding='utf-8') as f:
            f.write(json.dumps(record) + '\n')
        return record


def read_events(path) -> list[dict]:
    """Every event in a log file, oldest first. splitlines() also splits at the rarer line breaks, such
    as U+2028: one more reason write() escapes them."""
    text = Path(path).read_text(encoding='utf-8')
    return [json.loads(line) for line in text.splitlines() if line.strip()]


@dataclass
class Summary:
    events: int = 0
    first: str = ''                      # the time of the first event, as written
    last: str = ''                       # the time of the last event
    failures: int = 0                    # 'failure' events
    lockouts: Counter = field(default_factory=Counter)      # account -> lockouts
    blocks: Counter = field(default_factory=Counter)        # address -> blocks
    refused: Counter = field(default_factory=Counter)       # reason -> tries refused
    addresses_per_account: dict = field(default_factory=dict)   # account -> set of addresses that failed on it
    accounts_per_address: dict = field(default_factory=dict)    # address -> set of accounts it failed on


# ------------------------------------------------------------------------------ TODO 6: the summary
def summarise(events: list[dict]) -> Summary:
    """Count the events into a Summary:
    - events, and first and last: the 'time' of the first and of the last event (empty text if none);
    - failures: the number of 'failure' events. Each one also adds its ip to addresses_per_account[user]
      and its user to accounts_per_address[ip] (sets, so each counts once);
    - lockouts[user] for each 'lockout' event, blocks[ip] for each 'ip_block' event, and
      refused[reason] for each 'refused' event.
    Skip event types you do not know: a newer log may have more kinds."""
    summary = Summary(events=len(events))
    if events:
        summary.first = events[0].get('time', '')
        summary.last = events[-1].get('time', '')
    for event in events:
        kind = event.get('event')
        if kind == 'failure':
            summary.failures += 1
            user, ip = event.get('user'), event.get('ip')
            summary.addresses_per_account.setdefault(user, set()).add(ip)
            summary.accounts_per_address.setdefault(ip, set()).add(user)
        elif kind == 'lockout':
            summary.lockouts[event['user']] += 1
        elif kind == 'ip_block':
            summary.blocks[event['ip']] += 1
        elif kind == 'refused':
            summary.refused[event['reason']] += 1
    return summary


def plural(n: int, word: str) -> str:
    """'1 account', '6 accounts', '6 addresses'."""
    if n == 1:
        return f'{n:,} {word}'
    return f'{n:,} {word}' + ('es' if word.endswith(('s', 'sh', 'ch', 'x')) else 's')


def report(summary: Summary, name: str) -> str:
    """The summary as text, for the terminal and for a file."""
    refused = ', '.join(f'{reason} {n:,}' for reason, n in summary.refused.most_common())
    lines = [f'Audit summary of {name}',
             f'  {plural(summary.events, "event")}, from {summary.first} to {summary.last}', '',
             f'  Wrong passwords   {summary.failures:>6,}',
             f'  Lockouts          {sum(summary.lockouts.values()):>6,}   on {plural(len(summary.lockouts), "account")}',
             f'  Address blocks    {sum(summary.blocks.values()):>6,}',
             f'  Tries refused     {sum(summary.refused.values()):>6,}   {refused}', '']
    if summary.lockouts:
        lines.append('Accounts locked out')
        for user, n in sorted(summary.lockouts.items(), key=lambda item: (-item[1], item[0])):
            sources = len(summary.addresses_per_account.get(user, ()))
            lines.append(f'  {user:<18}{plural(n, "lockout"):<14}wrong passwords from {plural(sources, "address")}')
        lines.append('')
    if summary.blocks:
        lines.append('Addresses blocked')
        for ip, n in sorted(summary.blocks.items(), key=lambda item: (-item[1], item[0])):
            accounts = len(summary.accounts_per_address.get(ip, ()))
            lines.append(f'  {ip:<18}{plural(n, "block"):<14}wrong passwords on {plural(accounts, "account")}')
        lines.append('')
    return '\n'.join(lines).rstrip('\n') + '\n'


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Summarise a Login Guard audit log.')
    parser.add_argument('log', help='the audit log, such as audit.jsonl')
    parser.add_argument('--out', help='also save the summary to this file')
    args = parser.parse_args(argv)
    try:
        events = read_events(args.log)
    except FileNotFoundError:
        print(f'There is no audit log at {args.log}: run login.py or attack.py first.')
        return 1
    except json.JSONDecodeError:
        print(f'{args.log} has a line that is not JSON: is it an audit log?')
        return 1
    text = report(summarise(events), Path(args.log).name)
    print(text, end='')
    if args.out:
        Path(args.out).write_text(text, encoding='utf-8')
        print(f'Saved to {args.out}')
    return 0


if __name__ == '__main__':
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.exit(main())
