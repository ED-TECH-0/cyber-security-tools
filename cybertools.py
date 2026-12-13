#!/usr/bin/env python3
"""Cyber Security Tools: one launcher for the seven tools.

    python cybertools.py                 interactive menu
    python cybertools.py list            list the tools
    python cybertools.py <tool> [args]   run one tool (e.g. scan 127.0.0.1)
    python cybertools.py demo            quick demo of all seven tools
    python cybertools.py check           run every tool's checker
    python cybertools.py doctor          check this machine and the project
    python cybertools.py <tool> --help   full help for one tool

Nothing here changes how the tools work: each command runs the tool's own
script in its own folder, exactly as if you had cd'd there.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VERSION = "2.0.0"

TOOLS = [
    {
        "key": "password-coach",
        "aliases": ("password", "passwords", "coach", "1"),
        "name": "Password Coach",
        "script": "password-coach/coach.py",
        "blurb": "Rate a password like an attacker would, and get advice.",
        "example": "python cybertools.py password-coach --file data/practice-passwords.csv",
        "demo": ["--demo"],
    },
    {
        "key": "port-check",
        "aliases": ("port", "ports", "scan", "2"),
        "name": "Port Check",
        "script": "port-check/portcheck.py",
        "blurb": "Scan TCP ports, tell open/closed/filtered apart, read banners.",
        "example": "python cybertools.py port-check 127.0.0.1 --ports 6100-6110 --banner",
        "demo": ["--demo"],
    },
    {
        "key": "mail-check",
        "aliases": ("mail", "email", "phish", "3"),
        "name": "Mail Check",
        "script": "mail-check/mailcheck.py",
        "blurb": "Score .eml files for phishing signs and write a report.",
        "example": "python cybertools.py mail-check data/inbox --summary",
        "demo": ["--demo"],
    },
    {
        "key": "file-lock",
        "aliases": ("file", "lock", "filelock", "4"),
        "name": "File Lock",
        "script": "file-lock/protect.py",
        "blurb": "Lock one file with AES-256-GCM; refuse any changed bit.",
        "example": "python cybertools.py file-lock info data/plan.txt.enc",
        "demo": ["--demo"],
    },
    {
        "key": "login-guard",
        "aliases": ("login", "guard", "5"),
        "name": "Login Guard",
        "script": "login-guard/login.py",
        "blurb": "Slow, lock and block password guessing; audit every decision.",
        "example": "python cybertools.py login-guard --replay data/login-events.csv",
        "demo": ["--demo"],
    },
    {
        "key": "folder-vault",
        "aliases": ("vault", "folder", "6"),
        "name": "Folder Vault",
        "script": "folder-vault/vault.py",
        "blurb": "Lock a whole folder tree under one passphrase, restore exactly.",
        "example": "python cybertools.py folder-vault log data/practice-vault",
        "demo": ["--demo"],
    },
    {
        "key": "packet-lens",
        "aliases": ("packet", "packets", "sniff", "pcap", "7"),
        "name": "Packet Lens",
        "script": "packet-lens/sniff.py",
        "blurb": "Decode pcap captures or live traffic; summarise and log it.",
        "example": "python cybertools.py packet-lens data/office.pcap --summary",
        "demo": ["--demo"],
    },
]

BY_KEY = {tool["key"]: tool for tool in TOOLS}
ALIASES = {name: tool for tool in TOOLS for name in (tool["key"], *tool["aliases"])}

USE_COLOR = False


def _supports_color(no_color: bool) -> bool:
    return (
        not no_color
        and "NO_COLOR" not in os.environ
        and os.environ.get("TERM") != "dumb"
        and sys.stdout.isatty()
    )


def paint(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def ok(text: str) -> str:
    return paint("32", text)


def warn(text: str) -> str:
    return paint("33", text)


def bad(text: str) -> str:
    return paint("31", text)


def info(text: str) -> str:
    return paint("36", text)


def bold(text: str) -> str:
    return paint("1", text)


def dim(text: str) -> str:
    return paint("2", text)


def rule(char: str = "-", width: int = 78) -> str:
    return dim(char * width)


def banner() -> None:
    print()
    print(bold("  Cyber Security Tools") + dim(f"  v{VERSION}"))
    print(dim("  Seven small, self-contained security tools. Run one, or press d for a demo."))
    print()


def list_tools() -> None:
    banner()
    print(f"  {'#':<3}{'Tool':<24}{'Folder':<18}What it does")
    print("  " + rule("-", 96))
    for number, tool in enumerate(TOOLS, 1):
        name = f"{number:<3}{tool['name']}"
        print(f"  {name:<27}{tool['key'] + '/':<18}{tool['blurb']}")
    print()
    print(dim("  Run one:"), "python cybertools.py <tool> [args]")
    print(dim("  Example:"), TOOLS[0]["example"])
    print(dim("  Help:   "), "python cybertools.py <tool> --help")
    print()


def tool_dir(tool: dict) -> Path:
    return ROOT / tool["key"]


def run_tool(tool: dict, args: list[str]) -> int:
    script = ROOT / tool["script"]
    if not script.exists():
        print(bad(f"ERROR: {tool['name']} is missing: {script}"))
        return 1
    cmd = [sys.executable, str(script), *args]
    try:
        return subprocess.run(cmd, cwd=tool_dir(tool)).returncode
    except KeyboardInterrupt:
        print()
        print(warn("Stopped."))
        return 130
    except OSError as err:
        print(bad(f"ERROR: could not start {tool['name']}: {err}"))
        return 1


def run_demo(only: list[str] | None = None) -> int:
    selected = [t for t in TOOLS if not only or t["key"] in only or any(a in only for a in t["aliases"])]
    if not selected:
        print(bad("ERROR: no such tool. Run `python cybertools.py list`."))
        return 2
    failures = 0
    for index, tool in enumerate(selected, 1):
        print()
        print(bold(f"[{index}/{len(selected)}] {tool['name']}"))
        print(rule())
        code = run_tool(tool, tool["demo"])
        if code == 0:
            print(ok(f"  OK  {tool['name']} demo finished."))
        else:
            failures += 1
            print(bad(f"  FAIL  {tool['name']} demo exited with code {code}."))
            print(dim(f"        Try: {tool['example']}"))
    print()
    if failures:
        print(bad(f"{failures} of {len(selected)} demos failed."))
        return 1
    print(ok(f"All {len(selected)} demos finished."))
    return 0


COUNT_RE = re.compile(r"(\d+) of (\d+) checks passed")


def run_checks() -> int:
    banner()
    failures = 0
    for tool in TOOLS:
        print(bold(f"  {tool['name']}"))
        check = tool_dir(tool) / "check.py"
        if not check.exists():
            print(bad("    FAIL  check.py is missing"))
            failures += 1
            continue
        try:
            done = subprocess.run(
                [sys.executable, "check.py"],
                cwd=tool_dir(tool),
                capture_output=True,
                text=True,
                timeout=300,
            )
        except subprocess.TimeoutExpired:
            print(bad("    FAIL  timed out after 300 seconds"))
            failures += 1
            continue
        match = COUNT_RE.search(done.stdout)
        if done.returncode == 0 and match and match.group(1) == match.group(2):
            print(ok(f"    PASS  {match.group(1)}/{match.group(2)} checks"))
        else:
            failures += 1
            print(bad(f"    FAIL  exit {done.returncode}"))
            tail = (done.stdout or done.stderr).strip().splitlines()[-3:]
            for line in tail:
                print(dim("          " + line))
    print()
    if failures:
        print(bad(f"{failures} of {len(TOOLS)} tools have failing checks."))
        return 1
    print(ok(f"All {len(TOOLS)} tools pass their checks."))
    return 0


def run_doctor() -> int:
    banner()
    problems = 0
    version = sys.version_info
    if version >= (3, 10):
        print(ok(f"  OK    Python {version.major}.{version.minor}.{version.micro}"))
    else:
        problems += 1
        print(bad(f"  FAIL  Python {version.major}.{version.minor} found; 3.10 or newer is needed."))
    try:
        import cryptography  # noqa: F401
        from importlib.metadata import version as package_version

        print(ok(f"  OK    cryptography {package_version('cryptography')} installed"))
    except Exception:  # missing package, or no installed metadata
        problems += 1
        print(warn("  WARN  cryptography is not installed."))
        print(dim("        File Lock and Folder Vault need it: pip install -r requirements.txt"))
    for tool in TOOLS:
        script = ROOT / tool["script"]
        check = tool_dir(tool) / "check.py"
        if script.exists() and check.exists():
            print(ok(f"  OK    {tool['name']:<20} {tool['key']}/"))
        else:
            problems += 1
            print(bad(f"  FAIL  {tool['name']:<20} missing files in {tool['key']}/"))
    print()
    if problems:
        print(bad(f"{problems} problem(s) found."))
        return 1
    print(ok("This machine is ready."))
    print(dim("  Next: python cybertools.py list   or   python cybertools.py demo"))
    return 0


def menu() -> int:
    while True:
        banner()
        for number, tool in enumerate(TOOLS, 1):
            print(f"  {number}. {bold(tool['name']):<30} {dim(tool['blurb'])}")
        print()
        print(f"  {info('d')} demo all     {info('c')} check all     {info('l')} list tools     {info('q')} quit")
        print()
        try:
            choice = input(bold("  Choose a tool (1-7), or d/c/l/q: ")).strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        print()
        if choice in ("q", "quit", "exit"):
            print(dim("  Bye."))
            return 0
        if choice in ("d", "demo"):
            run_demo()
        elif choice in ("c", "check"):
            run_checks()
        elif choice in ("l", "list"):
            list_tools()
        elif choice in ALIASES:
            tool = ALIASES[choice]
            print(bold(f"  {tool['name']}"))
            print(dim(f"  {tool['example']}"))
            print()
            run_tool(tool, [])
        else:
            print(warn("  Please choose 1-7, d, c, l or q."))
            continue
        try:
            input(dim("\n  Press Enter to continue..."))
        except (EOFError, KeyboardInterrupt):
            print()
            return 0


def print_help() -> None:
    banner()
    print("  usage: python cybertools.py [command] [args...]")
    print()
    print(bold("  commands"))
    print("    list                     list the seven tools")
    print("    <tool> [args...]         run a tool (see names below)")
    print("    demo [tool ...]          run the quick demo of all or some tools")
    print("    check                    run every tool's checker")
    print("    doctor                   check Python, cryptography and project files")
    print("    menu                     open the interactive menu (default)")
    print("    --version                print the version")
    print()
    print(bold("  tools"))
    for tool in TOOLS:
        aliases = ", ".join(a for a in tool["aliases"] if not a.isdigit())
        print(f"    {tool['key']:<18} {tool['blurb']}")
        print(dim(f"    {'':<18} aliases: {aliases}"))
    print()
    print(bold("  examples"))
    for tool in TOOLS:
        print("    " + tool["example"])
    print()
    print(dim("  Every tool also has its own help: python cybertools.py <tool> --help"))
    print()


def main(argv: list[str] | None = None) -> int:
    global USE_COLOR
    args = list(sys.argv[1:] if argv is None else argv)
    no_color = "--no-color" in args
    args = [a for a in args if a != "--no-color"]
    USE_COLOR = _supports_color(no_color)

    if not args:
        if sys.stdin.isatty():
            return menu()
        print_help()
        return 0
    first = args[0].lower()
    if first in ("-h", "--help", "help"):
        print_help()
        return 0
    if first in ("-V", "--version", "version"):
        print(f"Cyber Security Tools {VERSION}")
        return 0
    if first in ("list", "ls", "--list"):
        list_tools()
        return 0
    if first == "menu":
        return menu()
    if first == "demo":
        return run_demo([a.lower() for a in args[1:]])
    if first in ("check", "test"):
        return run_checks()
    if first == "doctor":
        return run_doctor()
    if first == "run":
        if len(args) < 2:
            print(bad("ERROR: run needs a tool name. Try `python cybertools.py list`."))
            return 2
        args = args[1:]
        first = args[0].lower()
    if first in ALIASES:
        tool = ALIASES[first]
        return run_tool(tool, args[1:])
    print(bad(f"ERROR: unknown tool or command: {args[0]}"))
    print(dim("       Run `python cybertools.py list` to see the tools."))
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print()
        raise SystemExit(130)
