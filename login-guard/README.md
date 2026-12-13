# Login Guard

A sign-in guard that slows and then stops password guessing: short waits after wrong passwords, a 15-minute lockout after 5 in a row, address blocks against password spraying, and an audit log of every decision.

**Built for:** Workora Cyber Security, Task 5 (Login Attempt Control System)

## What it does

- Counts wrong passwords in a row for each account, whatever the capitals or spaces in the name
- Makes the next try wait 1, 2, then 4 seconds, and locks the account for 15 minutes at the 5th
- Blocks an address after 20 wrong passwords in 15 minutes on any accounts, which stops password spraying
- Decides before the password is checked, so a refusal gives nothing away, even to the right password
- Writes every failure, refusal, lockout and block to an audit log: one JSON line each, in UTC, never with a password
- Tested against a simulated brute-force loop: the password at guess 400 falls in 13 minutes without the guard, and would take about 20 hours with it

## New in this version

- **Interactive menu.** Run `python login.py` with no arguments on a terminal to choose sign-in by hand, replay a day, run the brute-force or spray demo, summarise a log, or quit. Piped input never opens the menu.
- **`--demo`.** `python login.py --demo` replays `data/login-events.csv` into a temporary log, prints the audit summary, and removes the log afterwards: nothing is left in the repo.
- **`--json`.** `python login.py --replay data/login-events.csv --json` prints one JSON object holding the replay totals and the `audit.summarise()` summary, and nothing else on stdout.
- **Audit JSON mode.** `python audit.py audit-replay.jsonl --json` prints the same summary as JSON; text remains the default.
- **`--quiet`.** Hides decorative output while still showing results and errors.
- **`--no-color`.** Turns off colour even on a terminal. Colour is also off automatically when output is piped or `NO_COLOR` is set.
- **Clearer lockouts.** Refusals now show a countdown and say that the lockout or address block lifts automatically.
- **Shared terminal layer.** `ui.py` gives every tool the same `OK` / `WARN` / `ERROR` / `INFO` prefixes, colour rules, `--version`, examples in `--help`, and one-line error hints instead of tracebacks.

## Run it

1. Install Python 3.10 or newer.
2. Nothing to install: Python 3.10 or newer is enough.
3. Test it against a brute-force loop: `python attack.py`, and against password spraying: `python attack.py --spray`.
4. Replay a made-up day of sign-ins: `python login.py --replay data/login-events.csv`, then summarise its log: `python audit.py audit-replay.jsonl`.
5. Sign in by hand with the practice account in data/practice-login.txt: `python login.py` and choose option 1 (add `--lockout-minutes 1` to watch a short lockout).
6. Run the checks: `python check.py`.

## How I checked it

- `python check.py` runs the checks that came with the task.
- I ran the brute-force and spray simulations, replayed the practice day of sign-ins, and read the audit summary. I also signed in by hand to watch a lockout and confirm that the right password is refused while the account is locked.

## Test logs

audit-brute-force.jsonl, audit-spray.jsonl and audit-replay.jsonl are the audit logs of the three test runs, one JSON line for each event. audit-summary.txt is the summary of the replay. Every account, address and sign-in in them is made up, and no password is in any of them.

## What this project taught me

This project taught me that the decision must come before the password check, so a locked account gives nothing away even to the right password. The hardest part was keeping the per-address window and the per-account counter consistent. Next I would add two-step sign-in and a persistent store.
