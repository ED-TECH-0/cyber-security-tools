"""scanner.py: finds which TCP ports on a computer answer, and what is listening on them.

Done for you: the usual service for well-known ports, reading a service's first words (grab_banner),
writing ports as short ranges, the totals line and the results table.
Yours: TODO 1 to TODO 6. Run "python check.py" after each one.

Scan only your own computer, or a machine you have written permission to test.
"""
from __future__ import annotations

import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

OPEN, CLOSED, FILTERED, ERROR = 'open', 'closed', 'filtered', 'error'

# Windows does not accept the first refusal: it keeps trying for about 2 seconds before it reports a closed
# port. A shorter timeout would call those closed ports filtered.
DEFAULT_TIMEOUT = 3.0
DEFAULT_WORKERS = 200          # ports checked at the same time
MAX_WORKERS = 500
BANNER_WAIT = 1.0              # seconds to wait for a service's first words

# The service usually found on a well-known port. It is only a guess: any program can listen on any port.
COMMON_SERVICES = {
    21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns', 80: 'http', 110: 'pop3', 135: 'msrpc',
    139: 'netbios', 143: 'imap', 443: 'https', 445: 'smb', 993: 'imaps', 995: 'pop3s', 1433: 'mssql',
    3306: 'mysql', 3389: 'rdp', 5432: 'postgresql', 5900: 'vnc', 6379: 'redis', 8080: 'http-alt',
    8443: 'https-alt', 27017: 'mongodb',
}

# The address ranges of home, college and office networks, and of two computers joined by one cable.
# Python's is_private is wider than this: it also says True for documentation addresses such as 203.0.113.5.
LOCAL_NETWORKS = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
                                                    '169.254.0.0/16')]


@dataclass
class Result:
    """What one port did when Port Check tried to connect."""
    port: int
    state: str                 # open, closed, filtered or error
    seconds: float             # how long the answer took
    service: str = ''          # the usual service on this port, from COMMON_SERVICES
    banner: str = ''           # the first line the service sent, cleaned by clean_banner()
    detail: str = ''           # for an error: what went wrong


@dataclass
class Scan:
    """One whole scan, for the log."""
    host: str                  # what was typed, such as localhost
    ip: str                    # the IPv4 address that was scanned
    where: str                 # this computer, local network or internet
    ports: list[int]
    timeout: float
    workers: int
    banner: bool
    started: datetime          # with its time zone: datetime.now().astimezone()
    seconds: float
    results: list[Result] = field(default_factory=list)


# ------------------------------------------------------------------------------ TODO 1: which ports
def parse_ports(text: str) -> list[int]:
    """'22,80,8000-8010' -> [22, 80, 8000, 8001, ..., 8010]: sorted, each port once, spaces allowed.
    Anything else raises ValueError with a message that names the bad piece."""
    ports = set()
    for piece in text.replace(' ', '').split(','):
        if not piece:
            raise ValueError('there is an empty piece: write ports such as 22,80,8000-8010')
        low, dash, high = piece.partition('-')
        if not dash:
            try:
                port = int(piece)
            except ValueError:
                raise ValueError(f'{piece!r} is not a port or a range such as 8000-8010') from None
            if not 1 <= port <= 65535:
                raise ValueError(f'{piece!r}: ports run from 1 to 65535, with the lower number first')
            ports.add(port)
            continue
        try:
            first, last = int(low), int(high)
        except ValueError:
            raise ValueError(f'{piece!r} is not a port or a range such as 8000-8010') from None
        if not 1 <= first <= last <= 65535:
            raise ValueError(f'{piece!r}: ports run from 1 to 65535, with the lower number first')
        ports.update(range(first, last + 1))
    return sorted(ports)


# ------------------------------------------------------------------------------ TODO 2: where the target is
def resolve(host: str) -> tuple[str, str]:
    """The IPv4 address of host (a name or an address) and where it is: 'this computer' (127.x.x.x),
    'local network' (inside LOCAL_NETWORKS) or 'internet'. A name that cannot be found raises ValueError."""
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        raise ValueError(f'cannot find {host}: check the name or address') from None
    address = ipaddress.ip_address(ip)
    if address.is_loopback:
        where = 'this computer'
    elif any(address in network for network in LOCAL_NETWORKS):
        where = 'local network'
    else:
        where = 'internet'
    return ip, where


# ------------------------------------------------------------------------------ TODO 3: try one port
def probe(ip: str, port: int, timeout: float = DEFAULT_TIMEOUT, banner: bool = False,
          connect=socket.create_connection) -> Result:
    """Try a full TCP connection to ip:port with connect((ip, port), timeout) and name what happened:
    it connects: open (close the socket; with banner=True, first read grab_banner(sock));
    ConnectionRefusedError: closed; TimeoutError: filtered; any other OSError: error, its reason in detail.
    connect is socket.create_connection; check.py passes stand-ins that act like each kind of port."""
    start = time.perf_counter()
    try:
        sock = connect((ip, port), timeout)
    except ConnectionRefusedError:
        return Result(port, CLOSED, time.perf_counter() - start, COMMON_SERVICES.get(port, ''))
    except TimeoutError:
        return Result(port, FILTERED, time.perf_counter() - start, COMMON_SERVICES.get(port, ''))
    except OSError as err:
        return Result(port, ERROR, time.perf_counter() - start, COMMON_SERVICES.get(port, ''),
                      detail=err.strerror or str(err))
    seconds = time.perf_counter() - start
    banner_text = ''
    try:
        if banner:
            banner_text = grab_banner(sock)
    finally:
        sock.close()
    return Result(port, OPEN, seconds, COMMON_SERVICES.get(port, ''), banner_text)


# ------------------------------------------------------------------------------ TODO 4: many ports at once
def scan(ip: str, ports: list[int], timeout: float = DEFAULT_TIMEOUT, workers: int = DEFAULT_WORKERS,
         banner: bool = False, connect=socket.create_connection, progress=None) -> list[Result]:
    """probe() every port, with `workers` of them running at the same time (1 to MAX_WORKERS), and return
    the results sorted by port. progress(done, total), when given, is called after each port."""
    workers = max(1, min(workers, MAX_WORKERS))
    results = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        jobs = [pool.submit(probe, ip, port, timeout, banner, connect) for port in ports]
        for done, job in enumerate(as_completed(jobs), 1):
            results.append(job.result())
            if progress is not None:
                progress(done, len(ports))
    return sorted(results, key=lambda result: result.port)


# ------------------------------------------------------------------------------ the service's first words (done)
def grab_banner(sock, wait: float = BANNER_WAIT) -> str:
    """Many services speak first: ssh, ftp and mail servers greet whoever connects. If this one stays quiet
    for `wait` seconds, ask the way a web browser would (HEAD /): a web server answers, most others stay
    quiet. Returns the first line, cleaned by clean_banner(), or '' when the service says nothing."""
    sock.settimeout(wait)
    try:
        data = sock.recv(1024)
    except TimeoutError:                       # quiet, so ask; TimeoutError is an OSError, so it comes first
        try:
            sock.sendall(b'HEAD / HTTP/1.0\r\n\r\n')
            data = sock.recv(1024)
        except OSError:
            return ''
    except OSError:
        return ''
    return clean_banner(data)


# ------------------------------------------------------------------------------ TODO 5: make a banner safe to show
def clean_banner(data: bytes, size: int = 60) -> str:
    """The first line with text in it, safe to print: every character outside printable ASCII (space to ~)
    becomes '.', and a line longer than size is cut to size characters ending in '...'. For a web server's
    answer (it starts with HTTP/), add its Server header in brackets: 'HTTP/1.1 200 OK (nginx/1.24.0)'."""
    lines = [line.strip() for line in data.decode('latin-1').replace('\r\n', '\n').replace('\r', '\n').split('\n')]
    line = next((text for text in lines if text), '')
    if line.startswith('HTTP/'):
        for header in lines[1:]:
            name, colon, value = header.partition(':')
            if colon and name.strip().lower() == 'server' and value.strip():
                line += f' ({value.strip()})'
                break
    line = ''.join(char if ' ' <= char <= '~' else '.' for char in line)
    return line if len(line) <= size else line[:size - 3] + '...'


# ------------------------------------------------------------------------------ the layout (done)
def port_ranges(ports: list[int]) -> str:
    """[6100, 6106, 6107, 6108] -> '6100, 6106-6108'; an empty list -> 'none'."""
    parts, ports = [], sorted(ports)
    i = 0
    while i < len(ports):
        j = i
        while j + 1 < len(ports) and ports[j + 1] == ports[j] + 1:
            j += 1
        parts.append(str(ports[i]) if i == j else f'{ports[i]}-{ports[j]}')
        i = j + 1
    return ', '.join(parts) or 'none'


def summary(results: list[Result]) -> str:
    """'5 open, 6 closed, 0 filtered, 0 errors'."""
    count = {state: sum(r.state == state for r in results) for state in (OPEN, CLOSED, FILTERED, ERROR)}
    errors = 'error' if count[ERROR] == 1 else 'errors'
    return f'{count[OPEN]} open, {count[CLOSED]} closed, {count[FILTERED]} filtered, {count[ERROR]} {errors}'


def target_text(host: str, ip: str, where: str) -> str:
    """'localhost (127.0.0.1, this computer)', or '127.0.0.1 (this computer)' when host is the address."""
    return f'{ip} ({where})' if host == ip else f'{host} ({ip}, {where})'


def table(results: list[Result]) -> list[str]:
    """The results as lines of a table: a header, then one line per port."""
    lines = [f'{"PORT":<7}{"STATE":<10}{"SERVICE":<11}{"TIME":>6}  BANNER']
    for r in results:
        lines.append(f'{r.port:<7}{r.state:<10}{r.service or "-":<11}{r.seconds:>5.2f}s  {r.banner or r.detail}'
                     .rstrip())
    return lines


# ------------------------------------------------------------------------------ TODO 6: the log
def write_log(path: Path, scan: Scan):
    """Save the scan as a text file a reviewer can read later (UTF-8):
        Port Check log
        Started:  the start time with its time zone, scan.started.isoformat(timespec='seconds')
        Target:   target_text(...)
        Ports:    port_ranges(scan.ports) and how many, such as 6100-6110 (11 ports)
        Settings: timeout 3 s, 200 at a time, banners on (or off)
        Result:   summary(scan.results) and the time, such as 5 open, 6 closed, 0 filtered, 0 errors in 2.1 s
    then a blank line, table() of every port that is not closed, and a last line
        Closed:   port_ranges() of the closed ports"""
    lines = [
        'Port Check log',
        f'Started:  {scan.started.isoformat(timespec="seconds")}',
        f'Target:   {target_text(scan.host, scan.ip, scan.where)}',
        f'Ports:    {port_ranges(scan.ports)} ({len(scan.ports)} ports)',
        f'Settings: timeout {scan.timeout:g} s, {scan.workers} at a time, '
        f'banners {"on" if scan.banner else "off"}',
        f'Result:   {summary(scan.results)} in {scan.seconds:.1f} s',
        '',
    ]
    shown = [result for result in scan.results if result.state != CLOSED]
    if shown:
        lines.extend(table(shown))
    closed = [result.port for result in scan.results if result.state == CLOSED]
    lines.append(f'Closed:   {port_ranges(closed)}')
    path.write_text('\n'.join(lines) + '\n', encoding='utf-8')
