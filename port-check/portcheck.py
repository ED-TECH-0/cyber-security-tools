"""portcheck.py: Port Check on the command line.

    python portcheck.py 127.0.0.1 --common --banner               the 20 most useful ports
    python portcheck.py 127.0.0.1 --ports 6100-6110 --banner      the practice services
    python portcheck.py --demo                                    starts them, scans, stops them
    python portcheck.py 127.0.0.1 --ports 6100-6110 --json        machine-readable results

Scan only your own computer, or a machine you have written permission to test.
This file is done: your work is in scanner.py.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

from scanner import (CLOSED, DEFAULT_TIMEOUT, DEFAULT_WORKERS, ERROR, FILTERED, MAX_WORKERS, OPEN, Scan,
                     parse_ports, resolve, scan, summary, target_text, write_log)
from ui import STATE_STYLES, UI

SHOW_ALL_UP_TO = 50            # a scan of more ports than this hides its closed ports, unless --all
DEFAULT_PORTS = '1-1024'
VERSION = '2.0.0'

# The 20 ports most worth trying first. Used by --common, and by the interactive prompt as its default.
COMMON_PORTS = ('21,22,23,25,53,80,110,123,135,139,143,443,445,587,993,995,1433,3306,3389,8080')

EPILOG = """Examples:
  python portcheck.py 127.0.0.1 --common --banner
  python portcheck.py --demo
  python portcheck.py 127.0.0.1 --ports 6100-6110 --json > scan.json

Scan only your own computer, or one you have written permission to test.
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='portcheck.py',
        description='Check which TCP ports on a computer answer. Scan only your own computer, or one you '
                    'have written permission to test.',
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('host', nargs='?', help='a name or an address, such as localhost or 127.0.0.1 '
                                                '(prompted for when run with no arguments in a terminal)')
    parser.add_argument('--ports', metavar='PORTS', default=None,
                        help='ports and ranges, such as 22,80,8000-8010 (default 1-1024, or --common)')
    parser.add_argument('--common', action='store_true',
                        help='the 20 most useful ports, used when --ports is not given')
    parser.add_argument('--timeout', type=float, default=DEFAULT_TIMEOUT,
                        help=f'seconds to wait for each port (default {DEFAULT_TIMEOUT:g})')
    parser.add_argument('--workers', type=int, default=DEFAULT_WORKERS,
                        help=f'ports checked at the same time (default {DEFAULT_WORKERS}, at most {MAX_WORKERS})')
    parser.add_argument('--banner', action='store_true', help='read what each open port says first')
    parser.add_argument('--log', type=Path, help='save the results to this text file')
    visibility = parser.add_mutually_exclusive_group()
    visibility.add_argument('--all', action='store_true', help='list closed ports too, even in a big scan')
    visibility.add_argument('--open-only', action='store_true', help='show only ports that answered in the table')
    parser.add_argument('--json', action='store_true',
                        help='print one JSON object and nothing else on stdout')
    parser.add_argument('--demo', action='store_true',
                        help='start practice_server.py, scan 127.0.0.1 ports 6100-6110, then stop it')
    parser.add_argument('--quiet', action='store_true',
                        help='hide headings, progress and other decoration, but keep the results')
    parser.add_argument('--no-color', action='store_true', help='never use colour')
    parser.add_argument('--i-have-permission', action='store_true',
                        help='needed to scan an address on the internet')
    parser.add_argument('--version', action='version', version=f'%(prog)s {VERSION}')
    return parser


def _ask(prompt: str, default: str) -> str | None:
    """Ask a question with a default. Returns None when there is no answer (end of input)."""
    try:
        answer = input(f'{prompt} [{default}]: ').strip()
    except EOFError:
        return None
    return answer or default


def _counts(results) -> dict[str, int]:
    return {state: sum(result.state == state for result in results)
            for state in (OPEN, CLOSED, FILTERED, ERROR)}


def _json_payload(host: str, where: str, ports: list[int], timeout: float, workers: int, banner: bool,
                  started: datetime, results) -> dict:
    return {
        'tool': 'port-check',
        'target': host,
        'target_kind': where,
        'started': started.isoformat(timespec='seconds'),
        'settings': {
            'ports': ports,
            'timeout': timeout,
            'workers': workers,
            'banner': banner,
        },
        'summary': _counts(results),
        'results': [
            {
                'port': result.port,
                'state': result.state,
                'service': result.service,
                'banner': result.banner,
                'error': result.detail if result.state == ERROR else '',
                'seconds': round(result.seconds, 4),
            }
            for result in results
        ],
    }


def _show_table(ui: UI, results):
    rows, styles = [], []
    for result in results:
        rows.append([str(result.port), result.state, result.service or '-',
                     f'{result.seconds:.2f}s', result.banner or result.detail])
        styles.append([None, STATE_STYLES.get(result.state), None, None, None])
    ui.table(['PORT', 'STATE', 'SERVICE', 'TIME', 'BANNER'], rows,
             aligns=['right', 'left', 'left', 'right', 'left'], styles=styles)


def _scan_and_report(host: str, ports_text: str, args, out: UI, notice: UI, demo: bool = False) -> int:
    try:
        ports = parse_ports(ports_text)
    except ValueError as err:
        notice.error(f'Cannot scan: {err}',
                     hint='Ports are numbers from 1 to 65535, such as 22,80,8000-8010.')
        return 2
    try:
        ip, where = resolve(host)
    except ValueError as err:
        notice.error(f'Cannot scan: {err}',
                     hint='Check the name, or use an address such as 127.0.0.1.')
        return 2
    if where == 'internet' and not args.i_have_permission:
        notice.error(f'{target_text(host, ip, where)} is on the internet.',
                     hint='Scan it only if you own it or have written permission, then add --i-have-permission.')
        return 2

    workers = max(1, min(args.workers, MAX_WORKERS))
    banner = True if demo else args.banner
    if where == 'local network':
        notice.warn('This address is on your local network: scan only devices you own or have permission to test.')
    if not args.json and not args.quiet:
        title = 'Port Check demo' if demo else 'Port Check'
        out.heading(f'{title}: {target_text(host, ip, where)}')
        out.say(f'  {len(ports)} ports, timeout {args.timeout:g} s, {workers} at a time, '
                f'banners {"on" if banner else "off"}')
        out.say()

    progress = out.progress(len(ports), enabled=not args.json)
    started, clock = datetime.now().astimezone(), time.perf_counter()
    try:
        results = scan(ip, ports, args.timeout, workers, banner, progress=progress.update)
    except KeyboardInterrupt:
        notice.info('Stopped.')
        return 130
    finally:
        progress.finish()
    seconds = time.perf_counter() - clock

    if args.log:
        try:
            write_log(args.log, Scan(host, ip, where, ports, args.timeout, workers, banner, started, seconds,
                                     results))
        except OSError as err:
            notice.error(f'Could not save the log to {args.log}: {err.strerror or err}',
                         hint='Choose a folder you can write to, such as the current one.')
            return 1
        if not args.json and not args.quiet:
            out.ok(f'Log saved to {args.log}')

    if args.json:
        payload = _json_payload(host, where, ports, args.timeout, workers, banner, started, results)
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    if args.all:
        shown = results
    elif args.open_only or demo:
        shown = [result for result in results if result.state != CLOSED]
    elif len(results) <= SHOW_ALL_UP_TO:
        shown = results
    else:
        shown = [result for result in results if result.state != CLOSED]

    if shown:
        _show_table(out, shown)
        out.say()
    hidden = len(results) - len(shown)
    if hidden and not args.quiet and not args.open_only and not demo:
        out.info(f'Not shown: {hidden} closed ports (add --all to list them)')
    out.say(f'{len(results)} ports in {seconds:.1f} seconds: {summary(results)}')
    return 0


def _port_open(port: int, timeout: float = 0.2) -> bool:
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=timeout):
            return True
    except OSError:
        return False


def _wait_for_services(proc: subprocess.Popen, ports: list[int], timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if all(_port_open(port) for port in ports):
            return True
        if proc.poll() is not None:
            return False
        time.sleep(0.05)
    return False


def _run_demo(args, out: UI, notice: UI) -> int:
    folder = Path(__file__).resolve().parent
    script = folder / 'practice_server.py'
    if not script.exists():
        notice.error('Cannot find practice_server.py next to portcheck.py.',
                     hint='Run the demo from the port-check project folder.')
        return 2
    if not args.quiet and not args.json:
        notice.info('Starting practice_server.py...')
    try:
        proc = subprocess.Popen([sys.executable, str(script)], cwd=str(folder),
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError as err:
        notice.error(f'Could not start practice_server.py: {err}',
                     hint='Check that Python can run in this folder.')
        return 1
    try:
        if not _wait_for_services(proc, [6101, 6102, 6103, 6104, 6105]):
            notice.error('The practice services did not start in time.',
                         hint='Run python practice_server.py yourself, then scan 127.0.0.1 --ports 6100-6110 --banner.')
            return 1
        if not args.quiet and not args.json:
            notice.ok('Practice services are ready.')
        return _scan_and_report('127.0.0.1', '6100-6110', args, out, notice, demo=True)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pass
        if not args.quiet and not args.json:
            notice.info('Practice server stopped.')


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    out = UI(sys.stdout, no_color=args.no_color, quiet=args.quiet)
    notice = UI(sys.stderr, no_color=args.no_color, quiet=args.quiet) if args.json else out

    if not (args.timeout > 0):
        notice.error('Timeout must be greater than 0 seconds.', hint='Try --timeout 1.')
        return 2
    if args.demo:
        return _run_demo(args, out, notice)

    prompted = False
    if args.host is None:
        if not sys.stdin.isatty():
            notice.error('A host is required when input is not a terminal.',
                         hint='Try python portcheck.py --demo, or add a host such as 127.0.0.1.')
            return 2
        try:
            host = _ask('Host', '127.0.0.1')
        except KeyboardInterrupt:
            notice.info('Cancelled.')
            return 130
        if host is None:
            notice.error('No host was given.', hint='Run: python portcheck.py 127.0.0.1 --common')
            return 2
        args.host = host
        prompted = True

    if args.ports is not None:
        ports_text = args.ports
        if args.common and not args.quiet and not args.json:
            notice.warn('Both --ports and --common were given: using --ports.')
    elif args.common:
        ports_text = COMMON_PORTS
    elif prompted:
        try:
            ports_text = _ask('Ports', COMMON_PORTS)
        except KeyboardInterrupt:
            notice.info('Cancelled.')
            return 130
        if ports_text is None:
            notice.error('No ports were given.', hint=f'Run: python portcheck.py {args.host} --common')
            return 2
    else:
        ports_text = DEFAULT_PORTS

    return _scan_and_report(args.host, ports_text, args, out, notice)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except BrokenPipeError:
        # A pipe such as "| head" closed early: stop quietly instead of printing a traceback.
        try:
            sys.stdout.close()
        finally:
            os._exit(1)
