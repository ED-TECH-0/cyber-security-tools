# Port Check

A command-line tool that checks which TCP ports on a computer answer, tells open, closed and filtered apart, reads what each service says first, and saves a log of every scan.

**Built for:** Workora Cyber Security, Task 2 (Port Status Checker)

## New in this version

- `--json` prints one machine-readable JSON object (settings, summary and one result per port) and nothing else on stdout, so it can be piped or saved.
- `--common` scans the 20 most useful ports (21, 22, 23, 25, 53, 80, 110, 123, 135, 139, 143, 443, 445, 587, 993, 995, 1433, 3306, 3389, 8080) when `--ports` is not given.
- `--open-only` hides closed ports in the terminal table. Logs and `--json` still contain every port.
- `--demo` starts `practice_server.py`, scans `127.0.0.1` ports 6100-6110 with banners, prints a compact result and stops the server again.
- `--quiet` removes headings, progress and other decoration while keeping the table, totals and errors.
- `--no-color` turns colour off. Colour also switches off by itself when output is piped or `NO_COLOR` is set.
- Run `python portcheck.py` with no arguments in a terminal and it asks for the host (default `127.0.0.1`) and ports (default `--common`). It never prompts when arguments are supplied or when input is not a terminal.

## What it does

- Reads ports and ranges such as 22,80,8000-8010, and names any mistake in them
- Says whether the target is this computer, the local network or the internet, and asks for permission before it scans the internet
- Tries up to 500 ports at the same time, with a timeout for each
- Tells open, closed and filtered apart, and reports other network errors with their reason
- Reads what each open port says first (its banner) and makes it safe to print
- Saves a log with the time, the target, the settings, the totals and every port that answered

## Run it

1. Install Python 3.10 or newer.
2. Try the whole thing in one command: `python portcheck.py --demo`.
3. To scan by hand, start the practice services: `python practice_server.py`, and leave that terminal open.
4. In a second terminal, scan them: `python portcheck.py 127.0.0.1 --ports 6100-6110 --banner --log scan-log.txt`.
5. For machine-readable output: `python portcheck.py 127.0.0.1 --common --json > scan.json`.
6. Run the checks: `python check.py`.

## How I checked it

- `python check.py` runs the checks that came with the task.
- I started `practice_server.py`, scanned `127.0.0.1` with `--banner --log`, and checked that the five practice services showed their banners while unused ports were reported closed, not filtered.

## Use it responsibly

I scan only my own computer, or a machine I have written permission to test. The tool asks for --i-have-permission before it scans an address on the internet, and the practice services listen on 127.0.0.1 only.

## What this project taught me

This project taught me the difference between open, closed and filtered ports, and why every connection attempt needs a timeout. The hardest part was keeping a parallel scan ordered and its output readable. Next I would add service detection and rate limiting.
