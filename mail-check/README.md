# Mail Check

A command-line tool that reads emails saved as .eml files, lists the signs that each one is phishing, gives it a risk score and writes an audit report. It never opens a link or an attachment.

**Built for:** Workora Cyber Security, Task 3 (Email Risk Analyzer)

## What it does

- Reads the sender, Reply-To, Return-Path and the servers the email passed through
- Reads SPF, DKIM and DMARC from your own mail server's header, and ignores headers the sender forged
- Spots look-alike domains: swapped characters, one letter off, the real name inside another domain, and letters from other alphabets
- Checks every link: text that shows another address, IP addresses, shorteners, punycode and plain http
- Finds wording that rushes you or asks for a password, a code or money, and skips advice such as "Do not share this code"
- Scores each email from 0 to 100 and writes an audit report to print as PDF

## Run it

1. Install Python 3.10 or newer.
2. Rate the practice inbox: `python mailcheck.py data/inbox`.
3. See everything about one email: `python mailcheck.py data/inbox/phish-parcel-fee.eml`.
4. Write the report: `python mailcheck.py data/inbox --report report.html --notes notes.txt`, then open report.html in a browser and print it to PDF.
5. Run the checks: `python check.py`.

## New in this version (2.0.0)

- **`--json`** prints one JSON object and nothing else on stdout, ready for a script:
  `python3 mailcheck.py data/inbox --json > emails.json`. It has `tool`, `path`, `count`, a `summary`
  (`genuine`, `low`, `medium`, `high`, `very_high`, `phishing`) and an `emails` list. Each email has
  `file`, `score`, `level`, `subject`, `from`, `problems` (the sign names) and `reasons` (the plain-English
  explanations). `genuine` is the count of Low emails; `phishing` is Medium or higher.
- **`--summary`** prints only the folder totals, not each email. It still works with `--report`.
- **`--min-score N`** hides emails scoring below N (0 to 100) in the table and in the JSON `emails` list.
  The audit report still includes every email, and `summary` still describes the whole folder.
- **`--fail-level {low,medium,high,very-high}`** exits with code 2 when any email is at or above that level,
  and 0 otherwise, so a scheduled job can tell when a mailbox needs attention. Without this flag the exit
  codes are unchanged.
- **`--demo`** rates the bundled `data/inbox` and prints a compact coloured summary. It does not write a
  report file.
- **`--quiet`** suppresses headings, tables and OK/INFO lines, but keeps the result line, warnings, errors
  and any saved report path.
- **`--no-color`** turns colour off. Colour also turns off automatically when output is redirected, when
  `NO_COLOR` is set, or on a dumb terminal.
- **Interactive prompt:** run `python3 mailcheck.py` with no path in a terminal and it asks for a folder or
  file, offering `data/inbox` as the default. It never prompts when a path is supplied, when stdin is not a
  terminal, or when `check.py` runs the tool.

## How I checked it

- `python check.py` runs the checks that came with the task.
- I rated the whole practice inbox, opened a single email, and generated `report.html`, confirming that the six phishing samples score Medium or higher and the four genuine ones stay Low.

## Handling the samples

The practice emails are made up: their domains end in .example or .test and their IP addresses are kept for documentation, so no link goes anywhere real. Mail Check only reads the files; it never opens a link or an attachment.

## What this project taught me

This project taught me how SPF, DKIM and DMARC results appear in headers and why only the receiving server's header can be trusted. The hardest part was spotting look-alike domains without flagging genuine ones. Next I would add attachment inspection and a report for a whole mailbox.
