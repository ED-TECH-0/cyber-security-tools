# Cyber Security Tools

[![CI](https://github.com/ED-TECH-0/cyber-security-tools/actions/workflows/ci.yml/badge.svg)](https://github.com/ED-TECH-0/cyber-security-tools/actions/workflows/ci.yml)

Seven small, self-contained command-line security tools with one installable launcher. Each tool lives in its own folder, ships with practice data, and has a `check.py` that verifies its behaviour.

```bash
pip install -e .
cybertools list
cybertools doctor
cybertools demo
```

## Quick start

### Install it

```bash
git clone https://github.com/ED-TECH-0/cyber-security-tools.git
cd cyber-security-tools
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e .
cybertools doctor
```

After that, one command drives everything:

```bash
cybertools                # interactive menu
cybertools list           # the seven tools
cybertools demo           # try all seven safely
cybertools check          # run all seven checkers
cybertools config         # show configuration
```

`cryptography` and `tomli` (only on Python 3.10) are installed automatically.

### Or run from the checkout

No install needed for the standard-library tools, and `cryptography` may already be present:

```bash
python run.py             # interactive menu
python run.py list
python run.py demo
python run.py check
```

Every tool also still works on its own:

```bash
cd password-coach
python coach.py --file data/practice-passwords.csv
```

## What is new in 3.0

- **Installable package**: `pyproject.toml`, a `cybertools` console command, and `python -m cybertools`. A built wheel bundles all seven tools, so an install is self-contained.
- **One shared launcher** with a menu, aliases, demos, health checks and a single command that runs every checker.
- **Configuration file** at `~/.cybertools.toml` (or `$CYBERTOOLS_CONFIG`): colour mode, quiet mode, log location, and per-tool default arguments.
- **Structured logging**: every launcher action is appended to a JSON-lines file with timestamps, exit codes and durations. Secrets are redacted.
- **Test suite**: `pytest` unit tests plus integration tests that run all seven `check.py` files and verify JSON output.
- **Continuous integration**: GitHub Actions runs the suite on Python 3.10 and 3.12.
- **All the 2.0 conveniences**: interactive modes, `--demo`, `--json`, `--quiet`, `--no-color`, `--version`, coloured-but-pipe-safe output and helpful errors.

## The tools

| # | Folder | Tool | What it does | Useful flags |
|---|--------|------|--------------|--------------|
| 1 | [`password-coach/`](password-coach/) | Password Coach | Rates a password the way an attacker would guess it: policy, patterns, cheapest cover, strength and advice — without ever showing it. | `--json`, `--min-length`, `--demo` |
| 2 | [`port-check/`](port-check/) | Port Check | Scans TCP ports concurrently, tells open/closed/filtered apart, reads banners and writes a scan log. | `--json`, `--common`, `--open-only`, `--demo` |
| 3 | [`mail-check/`](mail-check/) | Mail Check | Reads `.eml` files, checks sender and SPF/DKIM/DMARC, spots look-alike domains and bad links, scores each email and writes a report. | `--json`, `--summary`, `--min-score`, `--fail-level`, `--demo` |
| 4 | [`file-lock/`](file-lock/) | File Lock | Locks one file with PBKDF2-derived AES-256-GCM and refuses a wrong password or any changed bit. | `info --json`, `--demo`, interactive menu |
| 5 | [`login-guard/`](login-guard/) | Login Guard | Slows, locks and blocks password guessing, and writes every decision to an audit log. | `--json`, `--demo`, interactive menu |
| 6 | [`folder-vault/`](folder-vault/) | Folder Vault | Locks a whole folder tree under a passphrase-wrapped data key, restores it exactly, and blocks path traversal. | `compare --json`, `log --json`, `--demo` |
| 7 | [`packet-lens/`](packet-lens/) | Packet Lens | Reads pcap captures or listens live, decodes Ethernet/IPv4/TCP/UDP, shows payloads and summarises traffic. | `--json`, `--detail`, `--top`, `--demo` |

## Configuration

```bash
cybertools config --init      # write a starter ~/.cybertools.toml
cybertools config             # show the resolved settings
```

```toml
[ui]
color = "auto"      # auto | always | never
quiet = false

[log]
enabled = true
path = "~/.local/state/cybertools/cybertools.jsonl"

[defaults]
# Used when a tool is started with no arguments.
port-check = ["127.0.0.1", "--common"]
packet-lens = ["data/office.pcap", "--summary"]
```

A broken config never blocks a tool: problems are reported by `cybertools doctor` and `cybertools config`, and safe defaults are used.

## Logging

Launcher actions are written as one JSON object per line:

```bash
cybertools logs              # the newest 20 events
cybertools logs --tail 50
cybertools logs --json
```

```json
{"duration_ms": 812.4, "event": "tool.finish", "exit": 0, "tool": "mail-check", "ts": "2026-12-13T13:30:00.000+00:00"}
```

Set `[log].enabled = false` to turn it off. Password/passphrase/token-looking values in arguments are redacted before writing.

## Development

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
python -m pytest -q
```

The suite contains:

- unit tests for configuration, logging, the registry and the CLI;
- integration tests that run every tool's own `check.py`;
- JSON contract tests that confirm machine output parses and never leaks a password.

CI runs the same commands on Python 3.10 and 3.12 in `.github/workflows/ci.yml`.

## Verification

| Tool | Result |
|------|--------|
| Password Coach | 15 / 15 checks |
| Port Check | 16 / 16 checks |
| Mail Check | 16 / 16 checks |
| File Lock | 16 / 16 checks |
| Login Guard | 16 / 16 checks |
| Folder Vault | 16 / 16 checks |
| Packet Lens | 16 / 16 checks |

```bash
cybertools check
```

## Repository layout

```
cyber-security-tools/
├── src/cybertools/        # launcher package: cli, config, logs, registry, runner, ui
├── tests/                 # pytest unit + integration tests
├── .github/workflows/     # CI
├── run.py                 # run the launcher from a checkout
├── pyproject.toml         # packaging and console command
├── setup.py               # bundles the tool folders into the wheel
├── password-coach/        # Task 1
├── port-check/            # Task 2
├── mail-check/            # Task 3
├── file-lock/             # Task 4
├── login-guard/           # Task 5
├── folder-vault/          # Task 6
├── packet-lens/           # Task 7
└── README.md
```

Each tool folder contains the finished tool, its practice `data/`, its own `README.md`, `check.py` and a small `ui.py`.

## Use it responsibly

These tools were built for learning and for testing on your own computer, your own accounts and the practice data included in each folder. Scan only hosts you own or have written permission to test. All practice files are synthetic: the people, companies, addresses, emails and packets in them were invented for the task kits.
