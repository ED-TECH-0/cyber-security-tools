"""The seven tools and where their scripts live."""

from __future__ import annotations

import os
import sys
from pathlib import Path

TOOLS = [
    {
        "key": "password-coach",
        "aliases": ("password", "passwords", "coach", "1"),
        "name": "Password Coach",
        "script": "password-coach/coach.py",
        "blurb": "Rate a password like an attacker would, and get advice.",
        "example": "cybertools password-coach --file data/practice-passwords.csv",
        "demo": ["--demo"],
    },
    {
        "key": "port-check",
        "aliases": ("port", "ports", "scan", "2"),
        "name": "Port Check",
        "script": "port-check/portcheck.py",
        "blurb": "Scan TCP ports, tell open/closed/filtered apart, read banners.",
        "example": "cybertools port-check 127.0.0.1 --ports 6100-6110 --banner",
        "demo": ["--demo"],
    },
    {
        "key": "mail-check",
        "aliases": ("mail", "email", "phish", "3"),
        "name": "Mail Check",
        "script": "mail-check/mailcheck.py",
        "blurb": "Score .eml files for phishing signs and write a report.",
        "example": "cybertools mail-check data/inbox --summary",
        "demo": ["--demo"],
    },
    {
        "key": "file-lock",
        "aliases": ("file", "lock", "filelock", "4"),
        "name": "File Lock",
        "script": "file-lock/protect.py",
        "blurb": "Lock one file with AES-256-GCM; refuse any changed bit.",
        "example": "cybertools file-lock info data/plan.txt.enc",
        "demo": ["--demo"],
    },
    {
        "key": "login-guard",
        "aliases": ("login", "guard", "5"),
        "name": "Login Guard",
        "script": "login-guard/login.py",
        "blurb": "Slow, lock and block password guessing; audit every decision.",
        "example": "cybertools login-guard --replay data/login-events.csv",
        "demo": ["--demo"],
    },
    {
        "key": "folder-vault",
        "aliases": ("vault", "folder", "6"),
        "name": "Folder Vault",
        "script": "folder-vault/vault.py",
        "blurb": "Lock a whole folder tree under one passphrase, restore exactly.",
        "example": "cybertools folder-vault log data/practice-vault",
        "demo": ["--demo"],
    },
    {
        "key": "packet-lens",
        "aliases": ("packet", "packets", "sniff", "pcap", "7"),
        "name": "Packet Lens",
        "script": "packet-lens/sniff.py",
        "blurb": "Decode pcap captures or live traffic; summarise and log it.",
        "example": "cybertools packet-lens data/office.pcap --summary",
        "demo": ["--demo"],
    },
]

BY_KEY = {tool["key"]: tool for tool in TOOLS}
ALIASES = {name: tool for tool in TOOLS for name in (tool["key"], *tool["aliases"])}
TOOL_DIRS = tuple(tool["key"] for tool in TOOLS)


def _looks_like_root(path: Path) -> bool:
    return (path / "password-coach" / "coach.py").is_file()


def tool_root() -> Path:
    """Find the directory that holds the seven tool folders.

    Order: $CYBERTOOLS_HOME, the source checkout this package lives in, the
    ``_tools`` copy bundled into a wheel, then the current directory (so a
    cloned repo works even when the launcher is run from elsewhere).
    """
    override = os.environ.get("CYBERTOOLS_HOME")
    candidates = []
    if override:
        candidates.append(Path(override).expanduser())
    package = Path(__file__).resolve().parent
    candidates.append(package.parents[1])
    candidates.append(package / "_tools")
    candidates.append(Path.cwd())
    for candidate in candidates:
        if _looks_like_root(candidate):
            return candidate
    return candidates[0] if override else package.parents[1]


def tool_dir(tool: dict) -> Path:
    return tool_root() / tool["key"]


def tool_script(tool: dict) -> Path:
    return tool_root() / tool["script"]


def python_version_ok() -> bool:
    return sys.version_info >= (3, 10)
