# Cyber Security Tools

Seven small, self-contained command-line security tools built for the Workora Cyber Security internship tasks. Each tool lives in its own folder, uses only the Python standard library unless noted, ships with practice data, and has a `check.py` that verifies its behaviour.

## The tools

| # | Folder | Tool | What it does |
|---|--------|------|--------------|
| 1 | [`password-coach/`](password-coach/) | Password Coach | Rates a password the way an attacker would guess it: policy, patterns, cheapest cover, strength class and advice — without ever showing the password. |
| 2 | [`port-check/`](port-check/) | Port Check | Scans TCP ports concurrently, distinguishes open, closed and filtered, reads service banners and writes a scan log. |
| 3 | [`mail-check/`](mail-check/) | Mail Check | Reads `.eml` files, inspects sender and SPF/DKIM/DMARC results, spots look-alike domains and mismatched links, scores each email and writes an audit report. |
| 4 | [`file-lock/`](file-lock/) | File Lock | Locks a file with PBKDF2-derived AES-256-GCM and refuses to unlock it after a wrong password or any changed bit. |
| 5 | [`login-guard/`](login-guard/) | Login Guard | Slows and stops password guessing with delays, account lockouts, address blocks and a JSON-lines audit log. |
| 6 | [`folder-vault/`](folder-vault/) | Folder Vault | Locks a whole folder tree under a passphrase-wrapped data key, restores it exactly, and protects against path traversal. |
| 7 | [`packet-lens/`](packet-lens/) | Packet Lens | Reads pcap captures or listens live, decodes Ethernet/IPv4/TCP/UDP, shows payloads and summarises traffic and port scans. |

## Requirements

- Python 3.10 or newer.
- `cryptography` for `file-lock` and `folder-vault`:
  ```bash
  cd file-lock   # or folder-vault
  python -m venv .venv
  source .venv/bin/activate      # Windows: .venv\Scripts\activate
  pip install -r requirements.txt
  ```
- The other five tools need nothing beyond Python.

## Run a tool

Each folder is a complete project. Open it and follow its README, for example:

```bash
cd password-coach
python check.py
python coach.py --file data/practice-passwords.csv
```

```bash
cd port-check
python practice_server.py          # terminal 1
python portcheck.py 127.0.0.1 --ports 6100-6110 --banner --log scan-log.txt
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

Run any of them with:

```bash
cd <tool-folder>
python check.py
```

## Repository layout

```
cyber-security-tools/
├── password-coach/    # Task 1
├── port-check/        # Task 2
├── mail-check/        # Task 3
├── file-lock/         # Task 4
├── login-guard/       # Task 5
├── folder-vault/      # Task 6
├── packet-lens/       # Task 7
└── README.md
```

Each folder contains the finished tool, its practice `data/`, its own `README.md`, `check.py`, and (for the two cryptography tools) `requirements.txt`.

## Use it responsibly

These tools were built for learning and for testing on your own computer, your own accounts and the practice data included in each folder. Scan only hosts you own or have written permission to test. All practice files are synthetic: the people, companies, addresses, emails and packets in them were invented for the task kits.
