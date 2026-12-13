# Folder Vault

A command-line vault that locks whole folders with AES-256-GCM under a key wrapped by a passphrase with scrypt, keeps tested backups of its key file, and restores every file exactly or not at all.

**Built for:** Workora Cyber Security, Task 6 (Cryptographic Encryption Vault)

## New in this version

- **Interactive menu.** Run `python vault.py` with no command in a terminal and choose lock, restore, compare, backup-key, rekey, log, demo or quit. Enter takes the safe default (quit), and a restore asks before replacing files.
- **`--demo`.** `python vault.py --demo` builds a small synthetic tree in a temporary folder, locks it, restores it, compares every file by SHA-256, prints a success table, and removes the folder. It never writes into this project.
- **Machine-readable results.** `compare --json` prints one object:

  `{"tool":"folder-vault","action":"compare","same":12,"missing":0,"extra":0,"changed":0,"files_compared":12}`

  `log --json` prints the log entries with counts and no file names. Text stays the default for both.
- **Quieter or plainer output.** `--quiet` keeps results and errors and drops decoration; `--no-color` turns colour off. Colour is also off when stdout is not a terminal or `NO_COLOR` is set.
- **Friendlier runs.** Lock and restore draw a light progress line on a terminal and finish with `OK restored N files (SHA-256 verified)`. Errors are one line plus a hint: an existing restore folder mentions `--force`, and a wrong passphrase says nothing was written. `--version` prints the version, and `--help` ends with three worked examples.

## What it does

- Locks every file in a folder and all its folders, each on its own with AES-256-GCM, a new random nonce and its path as associated data
- Two keys: a random 256-bit data key locks the files, and a key made from the passphrase with scrypt (128 MB of memory a try) locks the data key
- Shows no file names: random object names and a locked list of files
- Restores only files that pass their tag and their SHA-256, and only inside the chosen folder: a changed, swapped or escaping file is never written
- Backs up the key file and tests the copy, and changes the passphrase in a second without touching a locked file
- Keeps a log of every lock, check, restore, key backup and passphrase change, with counts and no file names

## Run it

1. Install Python 3.10 or newer.
2. Make a virtual environment and turn it on: `python -m venv .venv`, then `.venv\Scripts\activate` on Windows or `source .venv/bin/activate` on macOS and Linux.
3. Install the package: `pip install -r requirements.txt`.
4. Lock the practice folder: `python vault.py lock data/company-docs my-vault -p data/passphrase.txt`.
5. Restore it and compare the two folders: `python vault.py restore my-vault restored -p data/passphrase.txt`, then `python vault.py compare data/company-docs restored`.
6. Back up the key file: `python vault.py backup-key my-vault backups -p data/passphrase.txt`.
7. Run the checks: `python check.py`.

## How I checked it

- `python check.py` runs the checks that came with the task.
- I locked and restored `data/company-docs`, compared all 12 files by SHA-256, opened the provided practice vault and the broken copy, and backed up and rekeyed the key file.

## Passphrases and keys

The practice passphrases are in data/passphrase.txt and data/new-passphrase.txt only so that the commands run without typing, and every practice file is made up. Without -p, Folder Vault asks for the passphrase and shows nothing as you type. A real passphrase never goes on the command line, in a file next to the vault, or on GitHub, and real vaults and key file backups stay off GitHub too.

## What this project taught me

This project taught me why a random data key wrapped by a passphrase-derived key is safer than using the passphrase directly. The hardest part was rejecting changed, swapped and escaping files without leaking names. Next I would stream very large files and add a key-file backup check to the test plan.
