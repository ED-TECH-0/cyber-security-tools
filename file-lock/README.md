# File Lock

A command-line tool that locks a file with a password, using AES-256-GCM and a key made with PBKDF2, and refuses to unlock it if a single bit was changed.

**Built for:** Workora Cyber Security, Task 4 (File Protection Utility)

## What it does

- Makes a 256-bit key from the password with PBKDF2-HMAC-SHA256, 600,000 rounds and a new random salt for every file
- Locks with AES-256-GCM, with a new random nonce for every file and a 16-byte tag that covers the data and the header
- Refuses to unlock when the password is wrong or one bit of the file was changed, and then saves nothing
- Checks the header first, and at once refuses other files, cut-short files, other formats and odd rounds
- Saves through a .part file and one rename, so nobody ever sees half a file
- Shows the SHA-256 of the data after locking and after unlocking, so you can see the two match

## Run it

1. Install Python 3.10 or newer.
2. Make a virtual environment and turn it on: `python -m venv .venv`, then `.venv\Scripts\activate` on Windows or `source .venv/bin/activate` on macOS and Linux.
3. Install the package: `pip install -r requirements.txt`.
4. Lock the practice payroll: `python protect.py lock data/payroll.csv -p data/passphrase.txt`.
5. Unlock it into a copy: `python protect.py unlock data/payroll.csv.enc -o unlocked.csv -p data/passphrase.txt`.
6. Run the checks: `python check.py`.
7. In a terminal, run `python protect.py` with no arguments to use the menu.

## New in this version

- **Interactive menu.** Run `python protect.py` in a terminal with no arguments and choose 1) lock, 2) unlock, 3) info, 4) demo, 5) quit. Quit is the default, file names are filled in for you, and the password is still asked for without showing it (or read with `-p FILE`). Piped input skips the menu, so scripts and `check.py` behave exactly as before.
- **`--json`.** `lock`, `unlock`, `info` and `demo` can print one JSON object instead of text. Lock and unlock summaries have `tool`, `action`, `input`, `output`, `bytes_in`, `bytes_out`, `sha256_in`, `sha256_out` and `success`; `info --json` has the header fields only (magic, version, method, rounds, salt and nonce lengths, file size) and never a password. `--json` wins over every other decoration, including `--quiet` and colour.
- **`--demo`.** `python protect.py --demo` (or `python protect.py demo`) writes a small sample file into a temporary folder, locks it, unlocks it, compares the two SHA-256 values and reports success. The folder is removed afterwards, so nothing is left in the repository.
- **`--quiet`.** `-q` / `--quiet` keeps the one-line result and any error, and drops the detail lines, notes and hints. It never changes an exit code.
- **`--no-color`.** Colour turns itself off automatically when the output is not a terminal, when `NO_COLOR` is set, or when `TERM=dumb`; `--no-color` forces it off on a terminal too. The one-line refusals keep their exact wording, so `Cannot unlock:` stays easy to find in a log.

The menu, colours, status prefixes (`OK`, `WARN`, `ERROR`, `INFO`), hints and JSON printing live in `ui.py`, which uses only the standard library.


## How I checked it

- `python check.py` runs the checks that came with the task.
- I locked and unlocked `data/payroll.csv` and compared the SHA-256 before and after. I also tried the wrong password and the changed copy; both were refused in one line and nothing was saved.

## Passwords

The practice passphrase is in data/passphrase.txt only so that the commands run without typing, and the practice files are made up. Without -p, File Lock asks for the password and shows nothing as you type. A real password never goes on the command line, in a file next to the data, or on GitHub.

## What this project taught me

This project taught me how PBKDF2 turns a password into a key and how AES-GCM's tag proves that the data and the header were not changed. The hardest part was getting the binary header exactly right. Next I would add key rotation and a detached signature for the locked file.
