# Password Coach

A command-line tool that rates a password the way an attacker would try to guess it, and says how to make it stronger. It never shows, saves or sends a password.

**Built for:** Workora Cyber Security, Task 1 (Password Strength Checker)

## What it does

- Checks a password policy: length, the four kinds of character, and no user name inside
- Shows the simple character-set estimate next to a realistic one
- Finds common words (even with @ for a), sequences, repeats, keyboard rows, years and breached passwords
- Works out the cheapest way to guess the whole password, in bits and in time
- Rates it Weak, Moderate, Strong or Exceptional, with advice that never repeats the password
- Rates a whole practice file at once and saves the results without passwords

## New in this version

- `--json` gives machine-readable output for one password or a whole `--file`. It never contains a password or any piece of one.
- `--min-length N` overrides the policy minimum length (the default is 12).
- `--demo` rates `data/practice-passwords.csv` and prints a compact coloured summary. Its CSV report goes to a temporary folder, not this repo.
- `--quiet` (`-q`) hides decoration but keeps results and errors. `--json` wins when both are given.
- `--no-color` turns colour off. Colour also turns off by itself when output is not a terminal or `NO_COLOR` is set.
- The interactive menu appears when you run `python coach.py` with no arguments: it asks for an optional user name, hides the password as you type, shows the panel, then lets you check another password or quit.
- `--version` prints the tool name and version, and `--help` ends with three runnable examples.

## Run it

1. Install Python 3.10 or newer.
2. Rate a password: `python coach.py` (nothing shows as you type).
3. Rate the practice passwords: `python coach.py --file data/practice-passwords.csv`.
4. Run the checks: `python check.py`.

## How I checked it

- `python check.py` runs the checks that came with the task.
- I also rated the practice file by hand, compared the pattern-aware estimate with the simple character-set estimate, and confirmed that no password appears in the terminal output or the saved report.

## Use it responsibly

Test only your own passwords and the practice files. The tool never prints, saves or sends a password, and the practice lists in data/ are made up.

## What this project taught me

This project taught me how much pattern-aware guessing changes the picture: a short password full of symbols can be far weaker than a long passphrase. The hardest part was the cheapest-cover search over overlapping patterns. Next I would add more pattern kinds and a larger local breach list.
