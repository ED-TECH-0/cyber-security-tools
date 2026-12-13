"""sniff.py: Packet Lens, a command-line packet sniffer. It uses your TODOs in packets.py, stats.py and
capture.py.

    python sniff.py data/office.pcap                          every packet in a capture file, then a summary
    python sniff.py data/office.pcap --summary                the summary only
    python sniff.py data/office.pcap --port 80 --payload 64   port 80 only, with each packet's first 64 bytes
    python sniff.py data/office.pcap --payload 32 --log office-log.txt      the same lines, kept in a log file
    python sniff.py data/office.pcap --json --top 5           one JSON object instead of text
    python sniff.py --demo                                    a compact summary of the practice capture
    python sniff.py --live --seconds 20 --log live-log.txt    listen to this computer's traffic (admin only)
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from capture import LINK_NAMES, NotPcap, PcapFile, PcapWriter, close_live, listen, open_live
from packets import Packet, decode, hexdump
from stats import FLAG_ORDER, Stats, size_text
from ui import UI, strip_ansi

VERSION = '1.1.0'
PROTOCOLS = ['tcp', 'udp', 'icmp', 'igmp', 'arp', 'ipv6', 'lldp']
HEADER = f'{"No.":>5} {"Time":>8} {"Length":>6}  {"Source":<21} {"Destination":<21} {"Proto":<5} Info'
HERE = Path(__file__).resolve().parent
EXAMPLES = """\
examples:
  python sniff.py data/office.pcap --summary
  python sniff.py data/office.pcap --port 80 --payload 64 --log office-log.txt
  python sniff.py data/office.pcap --json --top 5
  python sniff.py --demo
"""


class Output:
    """Prints each line, and writes it to the log file too when there is one.

    The log always gets the plain text, whatever colour the terminal shows. With --quiet only the summary,
    the errors and (when asked for) the log path reach the terminal; the log stays complete.
    """

    def __init__(self, log: str | None, ui: UI):
        self.ui = ui
        self.quiet = ui.quiet
        self.file = open(log, 'w', encoding='utf-8', newline='\n') if log else None

    def _log(self, text: str) -> None:
        if self.file:
            self.file.write(strip_ansi(text) + '\n')

    def emit(self, text: str = '', color: str | None = None, always: bool = False) -> None:
        """Log the plain line; show it unless --quiet hid it (or always=True for results and errors)."""
        self._log(text)
        if always or not self.quiet:
            print(self.ui.paint(text, color) if color else text)

    def write_log(self, text: str) -> None:
        """Write a whole plain block (a summary, or JSON) to the log."""
        self._log(text)

    def close(self) -> None:
        if self.file:
            self.file.close()


# ------------------------------------------------------------------ packet lines and matching
def endpoint(p: Packet, side: str) -> str:
    """Where a packet comes from or goes to: address:port, an address, or a MAC address."""
    if p.ip:
        ends = p.tcp or p.udp
        address = p.ip.src if side == 'src' else p.ip.dst
        return f'{address}:{ends.src_port if side == "src" else ends.dst_port}' if ends else address
    if p.eth:
        return p.eth.src if side == 'src' else p.eth.dst
    return '-'


def payload_preview(data: bytes, limit: int = 44) -> str:
    """A short, readable look at the data, or '' when it is mostly binary (TLS and the like)."""
    if not data or limit <= 0:
        return ''
    chunk = data[:limit]
    printable = sum(1 for b in chunk if 32 <= b < 127 or b in (9,))
    if printable < max(4, int(len(chunk) * 0.85)):
        return ''
    text = ''.join(chr(b) if 32 <= b < 127 else ' ' for b in chunk)
    return ' '.join(text.split())


def packet_line(p: Packet, start: float) -> str:
    """One aligned row: number, seconds, length, source, destination, protocol, description, notes and a
    readable preview of the data."""
    kind = p.kind if len(p.kind) <= 5 else 'other'
    text = (f'{p.number:>5} {p.time - start:>8.3f} {p.length:>6}  {endpoint(p, "src"):<21} '
            f'{endpoint(p, "dst"):<21} {kind:<5} {p.info}').rstrip()
    look = payload_preview(p.payload)
    if look:
        text += f'  | {look}'
    return text + (f'  [{"; ".join(p.notes)}]' if p.notes else '')


def matches(p: Packet, args) -> bool:
    if args.proto and p.kind.lower() != args.proto:
        return False
    ends = p.tcp or p.udp
    if args.port is not None and not (ends and args.port in (ends.src_port, ends.dst_port)):
        return False
    return not args.host or bool(p.ip and args.host in (p.ip.src, p.ip.dst))


def filters_text(args) -> str:
    parts = [f'{args.proto.upper()}' if args.proto else '', f'port {args.port}' if args.port is not None else '',
             f'host {args.host}' if args.host else '']
    return ', '.join(part for part in parts if part)


# ------------------------------------------------------------------ reading a capture
def decode_file(source: PcapFile, args):
    """Yield (frame number, decoded packet) for every record, honouring --count."""
    read = 0
    for record in source:
        if args.count and read >= args.count:
            break
        read += 1
        yield read, decode(record.data, source.linktype, read, record.time, record.length)


def scan_file(path: str, args, on_match=None) -> tuple[Stats, dict, int, float | None, PcapFile]:
    """Read a capture once: count the packets that match, learn DNS names, and call on_match(p, start) for
    each matching packet when a callback is given."""
    source = PcapFile(path)
    stats, names, read, start = Stats(), {}, 0, None
    for number, p in decode_file(source, args):
        read = number
        start = p.time if start is None else start
        names.update(p.names)
        if matches(p, args):
            stats.add(p)
            if on_match:
                on_match(p, start)
    return stats, names, read, start, source


# ------------------------------------------------------------------ the summary, with colour
def colour_report(report: str, ui: UI) -> list[str]:
    """Colour the plain summary: green for normal counts, yellow for odd packets, red for a port scan."""
    lines = []
    for line in report.splitlines():
        stripped = line.strip()
        if stripped.startswith('Summary'):
            lines.append(ui.paint(line, 'bold'))
        elif 'Port scan?' in line:
            lines.append(ui.paint(line, 'red'))
        elif stripped.startswith('Unusual'):
            lines.append(ui.paint(line, 'green' if stripped.endswith('nothing') else 'yellow'))
        elif stripped.startswith(('Packets', 'Started', 'Carrying', 'VLANs', 'In IPv4', 'Top ports',
                                  'TCP flags')):
            lines.append(ui.paint(line, 'green'))
        elif stripped.startswith('Top talkers'):
            lines.append(ui.paint(line, 'cyan'))
        else:
            lines.append(line)
    return lines


def show_summary(report: str, out: Output, ui: UI) -> None:
    """Put the summary in the log and on screen (it is a result, so --quiet keeps it)."""
    out.write_log(report)
    print('\n'.join(colour_report(report, ui)))


# ------------------------------------------------------------------ JSON
def packet_dict(p: Packet, start: float, payload_bytes: int = 0) -> dict:
    """One packet as JSON-friendly values. Payload hex is added only when a payload size was asked for."""
    item = {
        'number': p.number,
        'offset': round(p.time - start, 6),
        'time': datetime.fromtimestamp(p.time, timezone.utc).isoformat(),
        'length': p.length,
        'captured': p.captured,
        'source': endpoint(p, 'src'),
        'destination': endpoint(p, 'dst'),
        'protocol': p.kind,
        'info': p.info,
        'notes': p.notes,
    }
    if p.eth:
        item['src_mac'] = p.eth.src
        item['dst_mac'] = p.eth.dst
        if p.eth.vlan is not None:
            item['vlan'] = p.eth.vlan
    if payload_bytes > 0 and p.payload:
        data = p.payload[:payload_bytes]
        item['payload_hex'] = data.hex(' ')
        item['payload_text'] = payload_preview(data, payload_bytes)
    return item


def summary_dict(stats: Stats, names: dict, top: int) -> dict:
    return {
        'protocols': dict(stats.protocols.most_common()),
        'top_talkers': [{'address': addr, 'bytes': sent, 'name': names.get(addr, '')}
                        for addr, sent in stats.talkers.most_common(top)],
        'top_ports': [{'protocol': kind, 'port': port, 'packets': count}
                      for (kind, port), count in stats.ports.most_common(top)],
        'tcp_flags': {flag: stats.flags[flag] for flag in FLAG_ORDER if stats.flags[flag]},
        'unusual': dict(stats.unusual.most_common()),
        'port_scan': [{'source': src, 'destination': dst, 'count': len(ports), 'ports': ports}
                      for src, dst, ports in stats.scans()],
    }


def run_json(args, out: Output) -> int:
    """One JSON object on stdout and nothing else. Packets appear only with --detail or --payload."""
    if args.live:
        raise ValueError('--json reads a capture file; run it without --live')
    detail = bool(args.detail or args.payload)
    packets: list[dict] = []

    def on_match(p: Packet, start: float) -> None:
        if detail:
            packets.append(packet_dict(p, start, args.payload))

    stats, names, read, start, source = scan_file(args.file, args, on_match)
    document = {
        'tool': 'packet-lens',
        'file': Path(args.file).as_posix(),
        'count': stats.packets,
        'summary': summary_dict(stats, names, args.top),
    }
    if detail:
        document['packets'] = packets
    text = json.dumps(document, indent=2, ensure_ascii=False)
    print(text)
    out.write_log(text)
    if source.cut_off:
        print('The file ends in the middle of a packet: the capture stopped while saving it.', file=sys.stderr)
    return 0


# ------------------------------------------------------------------ demo
def run_demo(out: Output, ui: UI) -> int:
    """A compact, coloured summary of data/office.pcap, and no log."""
    path = HERE / 'data' / 'office.pcap'
    if not path.is_file():
        print(ui.error(f'no practice capture at {path.as_posix()}'), file=sys.stderr)
        print(ui.info('restore the data/ folder from the kit, or run: python sniff.py --help'), file=sys.stderr)
        return 1
    everything = SimpleNamespace(count=None, proto=None, port=None, host=None)
    stats, names, read, start, source = scan_file(str(path), everything)
    top = stats.talkers.most_common(1)
    scans = stats.scans()

    print(ui.bold(f'Packet Lens demo: {path.relative_to(HERE).as_posix()}'))
    print(ui.ok(f'{stats.packets} packets, {size_text(stats.bytes)} on the wire, over '
                f'{stats.last - stats.first:,.1f} seconds'))
    if stats.protocols:
        print(ui.ok('Protocols: ' + ', '.join(f'{name} {n}' for name, n in stats.protocols.most_common())))
    if top:
        address, sent = top[0]
        name = names.get(address, '')
        print(ui.ok(f'Top talker: {address}{f" ({name})" if name else ""}, {size_text(sent)} sent'))
    else:
        print(ui.info('Top talker: none'))
    if stats.unusual:
        print(ui.warn('Odd packets: ' + ', '.join(f'{what} {n}' for what, n in stats.unusual.most_common())))
    else:
        print(ui.ok('Odd packets: nothing'))
    if scans:
        for src, dst, ports in scans:
            print(ui.error(f'Port scan: {src} sent SYNs to {len(ports)} ports of {dst}'))
    else:
        print(ui.ok('Port scan: none'))
    if source.cut_off:
        print(ui.warn('The capture ends in the middle of a packet.'))
    return 0


# ------------------------------------------------------------------ reading a file or listening live
def run(args, out: Output, ui: UI) -> int:
    stats, names, read, start = Stats(), {}, 0, None

    def show(number: int, when: float, data: bytes, length: int, linktype: int) -> None:
        nonlocal read, start
        read += 1
        start = when if start is None else start
        p = decode(data, linktype, number, when, length)
        names.update(p.names)
        if not matches(p, args):
            return
        stats.add(p)
        if not args.summary:
            out.emit(packet_line(p, start))
            for line in hexdump(p.payload, args.payload):
                out.emit(line)

    if args.live:
        sock, linktype, where = open_live(args.interface)
        until = (f'for {args.seconds:g} seconds' if args.seconds else
                 f'until {args.count} packets have come' if args.count else 'until you press Ctrl+C')
        out.emit(ui.info(f'Packet Lens: listening on {where} {until}.'))
        if not args.summary:
            out.emit(HEADER)
        saved = PcapWriter(args.save, linktype) if args.save else None
        try:
            for number, (when, data) in enumerate(listen(sock, args.seconds, args.count), 1):
                if saved:
                    saved.write(when, data)
                show(number, when, data, len(data), linktype)
        except KeyboardInterrupt:
            out.emit(ui.warn('Stopped with Ctrl+C.'))
        finally:
            close_live(sock)
            if saved:
                saved.close()
                out.emit(ui.ok(f'Saved {saved.count} packets to {Path(args.save).as_posix()}: Wireshark opens it.'))
    else:
        source = PcapFile(args.file)
        out.emit(ui.info(f'Packet Lens: reading {Path(args.file).as_posix()} '
                         f'({LINK_NAMES[source.linktype]}).'))
        if not args.summary:
            out.emit(HEADER)

        def on_match(p: Packet, start_time: float) -> None:
            if not args.summary:
                out.emit(packet_line(p, start_time))
                for line in hexdump(p.payload, args.payload):
                    out.emit(line)

        stats, names, read, start, source = scan_file(args.file, args, on_match)
        if source.cut_off:
            out.emit(ui.warn('The file ends in the middle of a packet: the capture stopped while saving it.'))
    out.emit('')
    report = stats.report(names, top=args.top, read=read, matching=filters_text(args))
    show_summary(report, out, ui)
    return 0


# ------------------------------------------------------------------ command line
def positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f'{text!r} is not a whole number') from None
    if value < 1:
        raise argparse.ArgumentTypeError(f'{value} is too small: use 1 or more')
    return value


def whole_number(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f'{text!r} is not a whole number') from None
    if value < 0:
        raise argparse.ArgumentTypeError(f'{value} is below 0: use 0 or more')
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='sniff.py',
        description='Packet Lens: read packets from a capture file or from this computer\'s network, show '
                    'each one, and sum them up.',
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--version', action='version', version=f'Packet Lens {VERSION}')
    parser.add_argument('file', nargs='?', help='a pcap capture file to read, such as data/office.pcap')
    parser.add_argument('--live', action='store_true', help="listen to this computer's network (needs admin "
                                                            'rights)')
    parser.add_argument('--seconds', type=float, help='live: stop after this many seconds')
    parser.add_argument('--count', type=int, help='stop after this many packets')
    parser.add_argument('--interface', help='live: the address (Windows) or interface name (Linux) to listen on')
    parser.add_argument('--save', metavar='FILE', help='live: also save the packets to this pcap file')
    parser.add_argument('--proto', choices=PROTOCOLS, help='show and count only this protocol')
    parser.add_argument('--port', type=int, help='show and count only TCP or UDP packets to or from this port')
    parser.add_argument('--host', help='show and count only IPv4 packets to or from this address')
    parser.add_argument('--payload', type=whole_number, default=0, metavar='N',
                        help="show the first N bytes of each packet's data (default 0: none)")
    parser.add_argument('--summary', action='store_true', help='show only the summary, not every packet')
    parser.add_argument('--top', type=positive_int, default=10, metavar='N',
                        help='show this many top talkers and ports in the summary (default 10)')
    parser.add_argument('--json', action='store_true',
                        help='print one JSON object instead of text (add --detail or --payload for packets)')
    parser.add_argument('--detail', action='store_true',
                        help='with --json, include a per-packet array')
    parser.add_argument('--demo', action='store_true',
                        help='print a compact, coloured summary of data/office.pcap and write no log')
    parser.add_argument('--quiet', action='store_true',
                        help='hide the banner, packet rows and hex dumps; keep the summary and errors')
    parser.add_argument('--no-color', dest='no_color', action='store_true',
                        help='never use ANSI colour')
    parser.add_argument('--log', metavar='FILE', help='also write everything shown to this text file')
    return parser


def prompt_for_capture(ui: UI) -> str | None:
    """Ask for a capture file on a terminal. Blank takes the practice file; 'q' leaves."""
    preferred = HERE / 'data' / 'office.pcap'
    default = 'data/office.pcap'
    print(ui.bold('Packet Lens: no capture file was given.'))
    captures = sorted(p.name for p in (HERE / 'data').glob('*.pcap')) if (HERE / 'data').is_dir() else []
    if captures:
        print(ui.info('Captures in data/:'))
        for line in ui.table(['File'], [[name] for name in captures]):
            print('  ' + line)
    while True:
        try:
            answer = input(f'Capture file [{default}]: ').strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return None
        if answer.lower() in ('q', 'quit', 'exit'):
            return None
        choice = Path(answer) if answer else (preferred if preferred.is_file() else Path(default))
        if choice.is_file():
            return str(choice)
        print(ui.warn(f'there is no file at {choice.as_posix()}'))
        print(ui.info('type another path, or press Enter for data/office.pcap, or q to quit'))
        default = choice.as_posix()


def error_lines(err: BaseException, args) -> tuple[str, str]:
    """A friendly one-line error and a one-line hint, chosen for the failure."""
    if isinstance(err, NotPcap):
        return f'Cannot read it: {err}.', 'Save the capture as classic pcap in Wireshark (File > Save As).'
    if isinstance(err, FileNotFoundError):
        return (f'Cannot read it: there is no file at {Path(err.filename or args.file or "that path").as_posix()}',
                'Check the path; the practice capture is data/office.pcap.')
    if isinstance(err, PermissionError) or getattr(err, 'winerror', None) == 10013:
        if args.live:
            return ('Cannot listen: live capture needs administrator rights.',
                    'On Windows open the terminal with "Run as administrator"; on Linux use sudo, or read '
                    'data/office.pcap instead.')
        return (f'Cannot read it: permission denied for {Path(args.file or "that path").as_posix()}',
                'Check the file permissions, or copy the capture somewhere you can read.')
    if isinstance(err, OSError):
        if args.live:
            return f'Cannot listen: {str(err).rstrip(".")}.', 'Try another --interface, or read a capture file.'
        return f'Cannot read it: {(err.strerror or str(err)).rstrip(".")}.', 'Check that the file exists and is readable.'
    if isinstance(err, KeyboardInterrupt):
        return 'Stopped with Ctrl+C.', 'Nothing was left half-written.'
    if isinstance(err, ValueError):
        return f'Cannot do that: {err}.', 'Run python sniff.py --help for the options.'
    return f'Something went wrong: {err}', 'Run python sniff.py --help, or try data/office.pcap.'


def complain(err: BaseException, args, ui: UI, out: Output | None) -> int:
    message, hint = error_lines(err, args)
    if out is not None:
        out.emit(ui.error(message), always=True)
        out.emit(ui.info(hint), always=True)
    else:
        print(ui.error(message), file=sys.stderr)
        print(ui.info(hint), file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.demo:
        if args.file or args.live:
            parser.error('--demo reads data/office.pcap by itself: do not also give a capture file or --live')
        if args.log:
            parser.error('--demo writes no log; run data/office.pcap with --log to keep one')
    elif args.live:
        if args.file:
            parser.error('give a capture file to read, or --live to listen, but not both')
        if args.json:
            parser.error('--json reads a capture file; it does not work with --live')
    elif not args.file:
        if sys.stdin.isatty() and not args.json:
            chosen = prompt_for_capture(UI())
            if chosen is None:
                return 1
            args.file = chosen
            args.summary = True
        else:
            parser.error('give a capture file to read (for example data/office.pcap), or --demo, or --live')
    if not args.live and (args.seconds or args.interface or args.save):
        parser.error('--seconds, --interface and --save work only with --live')

    ui = UI(color=False if (args.no_color or args.json) else None, quiet=args.quiet)

    if args.json:
        out = Output(args.log, ui)
        try:
            return run_json(args, out)
        except (NotPcap, FileNotFoundError, PermissionError, OSError, ValueError) as err:
            return complain(err, args, ui, None)
        finally:
            out.close()

    if args.demo:
        return run_demo(Output(None, ui), ui)

    out = Output(args.log, ui)
    try:
        if args.log:
            command = ' '.join(['python', 'sniff.py'] + (argv if argv is not None else sys.argv[1:]))
            out.emit(f'Packet Lens log, {datetime.now(timezone.utc):%Y-%m-%d %H:%M:%S} UTC: {command}')
        return run(args, out, ui)
    except (NotPcap, FileNotFoundError, PermissionError, OSError, ValueError, KeyboardInterrupt) as err:
        return complain(err, args, ui, out)
    finally:
        out.close()
        if args.log:
            print(ui.ok(f'Log saved to {Path(args.log).as_posix()}'))


if __name__ == '__main__':
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.exit(main())
