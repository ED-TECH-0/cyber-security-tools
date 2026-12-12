# Port Check

A command-line tool that checks which TCP ports on a computer answer, tells open, closed and filtered apart, reads what each service says first, and saves a log of every scan.

**Built for:** Workora Cyber Security, Task 2 (Port Status Checker)

## What it does

- Reads ports and ranges such as 22,80,8000-8010, and names any mistake in them
- Says whether the target is this computer, the local network or the internet, and asks for permission before it scans the internet
- Tries up to 500 ports at the same time, with a timeout for each
- Tells open, closed and filtered apart, and reports other network errors with their reason
- Reads what each open port says first (its banner) and makes it safe to print
- Saves a log with the time, the target, the settings, the totals and every port that answered

## Run it

1. Install Python 3.10 or newer.
2. Start the practice services: `python practice_server.py`, and leave that terminal open.
3. In a second terminal, scan them: `python portcheck.py 127.0.0.1 --ports 6100-6110 --banner --log scan-log.txt`.
4. Run the checks: `python check.py`.

## How I checked it

- `python check.py` runs the checks that came with the task.
- I started `practice_server.py`, scanned `127.0.0.1` with `--banner --log`, and checked that the five practice services showed their banners while unused ports were reported closed, not filtered.

## Use it responsibly

I scan only my own computer, or a machine I have written permission to test. The tool asks for --i-have-permission before it scans an address on the internet, and the practice services listen on 127.0.0.1 only.

## What this project taught me

This project taught me the difference between open, closed and filtered ports, and why every connection attempt needs a timeout. The hardest part was keeping a parallel scan ordered and its output readable. Next I would add service detection and rate limiting.
