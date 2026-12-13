# Cyber Security Tools

Seven small, self-contained command-line security tools with one friendly launcher. Each tool lives in its own folder, ships with practice data, and has a `check.py` that verifies its behaviour.

```bash
python cybertools.py            # interactive menu
python cybertools.py list       # see the seven tools
python cybertools.py demo       # try every tool safely
python cybertools.py check      # run all seven checkers
```

## Quick start

```bash
git clone https://github.com/ED-TECH-0/cyber-security-tools.git
cd cyber-security-tools

# Optional: the two cryptography tools need this one package.
pip install -r requirements.txt

python cybertools.py doctor     # verify Python, cryptography and the files
python cybertools.py list       # choose a tool
python cybertools.py demo       # see all seven at work
```

Run one tool through the launcher, or directly from its folder:

```bash
python cybertools.py port-check 127.0.0.1 --common --banner
python cybertools.py mail-check data/inbox --summary
python cybertools.py packet-lens data/office.pcap --summary

cd password-coach && python coach.py --file data/practice-passwords.csv
```

Every tool has its own help:

```bash
python cybertools.py <tool> --help
```

## What is new in 2.0

- **One launcher** (`cybertools.py`) with a menu, tool aliases, demos, a health check and a single command that runs every checker.
- **Interactive mode** in every tool: run it with no arguments in a terminal and it guides you through the common path.
- **`--demo`** in every tool: a safe, self-contained run on the practice data (temporary files only).
- **Machine-readable output** with `--json` in the tools where it matters.
- **Consistent output**: colour that turns itself off when piped, `NO_COLOR` support, clear `OK` / `WARN` / `ERROR` / `INFO` labels, aligned tables and useful error hints.
- **Quieter automation**: `--quiet`, `--no-color`, `--version`, and meaningful exit codes (for example Mail Check's `--fail-level`).
- **Friendlier first run**: sensible defaults, progress on long operations, and no tracebacks for expected mistakes.

## The tools

| # | Folder | Tool | What it does | Useful new flags |
|---|--------|------|--------------|------------------|
| 1 | [`password-coach/`](password-coach/) | Password Coach | Rates a password the way an attacker would guess it: policy, patterns, cheapest cover, strength and advice — without ever showing it. | `--json`, `--min-length`, `--demo` |
| 2 | [`port-check/`](port-check/) | Port Check | Scans TCP ports concurrently, tells open/closed/filtered apart, reads banners and writes a scan log. | `--json`, `--common`, `--open-only`, `--demo` |
| 3 | [`mail-check/`](mail-check/) | Mail Check | Reads `.eml` files, checks sender and SPF/DKIM/DMARC, spots look-alike domains and bad links, scores each email and writes a report. | `--json`, `--summary`, `--min-score`, `--fail-level`, `--demo` |
| 4 | [`file-lock/`](file-lock/) | File Lock | Locks one file with PBKDF2-derived AES-256-GCM and refuses a wrong password or any changed bit. | `info --json`, `--demo`, interactive menu |
| 5 | [`login-guard/`](login-guard/) | Login Guard | Slows, locks and blocks password guessing, and writes every decision to an audit log. | `--json`, `--demo`, interactive menu |
| 6 | [`folder-vault/`](folder-vault/) | Folder Vault | Locks a whole folder tree under a passphrase-wrapped data key, restores it exactly, and blocks path traversal. | `compare --json`, `log --json`, `--demo` |
| 7 | [`packet-lens/`](packet-lens/) | Packet Lens | Reads pcap captures or listens live, decodes Ethernet/IPv4/TCP/UDP, shows payloads and summarises traffic. | `--json`, `--detail`, `--top`, `--demo` |

## Requirements

- Python 3.10 or newer.
- `cryptography` for **File Lock** and **Folder Vault** only:
  ```bash
  pip install -r requirements.txt
  ```
- The other five tools use only the Python standard library.

## Examples

```bash
# 1. Password Coach: rate the practice passwords
python cybertools.py password-coach --file data/practice-passwords.csv

# 2. Port Check: start the practice services, then scan them
cd port-check && python practice_server.py      # leave this running
python cybertools.py port-check 127.0.0.1 --ports 6100-6110 --banner --log scan-log.txt

# 3. Mail Check: score the practice inbox and write the report
python cybertools.py mail-check data/inbox --report report.html --notes notes.txt

# 4. File Lock: inspect a locked file without a password
python cybertools.py file-lock info data/plan.txt.enc --json

# 5. Login Guard: replay a made-up day of sign-ins
python cybertools.py login-guard --replay data/login-events.csv

# 6. Folder Vault: restore the provided practice vault and compare it
python cybertools.py folder-vault restore data/practice-vault restored -p data/passphrase.txt

# 7. Packet Lens: read the practice capture
python cybertools.py packet-lens data/office.pcap --summary
```

## Verification

Every tool's own checker passes:

| Tool | Result |
|------|--------|
| Password Coach | 15 / 15 checks |
| Port Check | 16 / 16 checks |
| Mail Check | 16 / 16 checks |
| File Lock | 16 / 16 checks |
| Login Guard | 16 / 16 checks |
| Folder Vault | 16 / 16 checks |
| Packet Lens | 16 / 16 checks |

Run them all at once:

```bash
python cybertools.py check
```

## Repository layout

```
cyber-security-tools/
├── cybertools.py          # the launcher: menu, demo, check, doctor
├── requirements.txt       # cryptography, for File Lock and Folder Vault
├── password-coach/        # Task 1
├── port-check/            # Task 2
├── mail-check/            # Task 3
├── file-lock/             # Task 4
├── login-guard/           # Task 5
├── folder-vault/          # Task 6
├── packet-lens/           # Task 7
└── README.md
```

Each folder contains the finished tool, its practice `data/`, its own `README.md`, `check.py`, a small shared-style `ui.py`, and (for the two cryptography tools) `requirements.txt`.

## Use it responsibly

These tools were built for learning and for testing on your own computer, your own accounts and the practice data included in each folder. Scan only hosts you own or have written permission to test. All practice files are synthetic: the people, companies, addresses, emails and packets in them were invented for the task kits.
