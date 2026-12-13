# Packet Lens

A command-line packet sniffer that reads pcap captures or listens on a raw socket, decodes Ethernet, IPv4, TCP and UDP headers byte by byte, and logs every packet with a summary of the traffic.

**Built for:** Workora Cyber Security, Task 7 (Network Packet Sniffer)

## What it does

- Reads pcap capture files from tcpdump or Wireshark, and listens live on Windows and Linux through a raw socket, with administrator rights
- Decodes the Ethernet header with VLAN tags, every IPv4 field with options and fragments, and TCP and UDP ports, flags and payloads
- Checks each IPv4 header with the RFC 1071 checksum, and marks fragments and packets the capture cut short
- Says what each packet carries: DNS names and answers, TLS server names, HTTP request lines, NTP times
- Shows payload bytes in hex and as text, and filters by protocol, port or address
- Sums up a capture: protocols, top ports and senders, TCP flags, odd packets and port scans, all saved to a log file

## New in this version

- `--json` prints one JSON object for a capture file: `tool`, `file`, `count`, and a `summary` with the
  protocols, top talkers, top ports, TCP flags, unusual packets and port scans. Add `--detail` (or
  `--payload N`) to include a per-packet array. Nothing else goes to stdout, so it pipes straight into `jq`.
- `--top N` chooses how many top talkers and top ports the summary shows (default 10).
- `--demo` reads `data/office.pcap` and prints a compact coloured summary: 196 packets, the top talker,
  the odd packets and the port scan. It writes no log.
- `--quiet` hides the banner, packet rows and hex dumps. The summary, errors and the log file stay complete.
- `--no-color` turns colour off. Colour also turns off by itself when the output is not a terminal or when
  `NO_COLOR` is set, so redirected output and logs are plain text.
- With no arguments on a terminal, Packet Lens asks for a capture file and offers `data/office.pcap` as the
  default, then shows its summary. It never prompts when arguments are given or when input is not a terminal.

## Run it

1. Install Python 3.10 or newer.
2. Nothing to install: Python 3.10 or newer is enough.
3. Read the practice capture: `python sniff.py data/office.pcap`, or only its summary: `python sniff.py data/office.pcap --summary`.
4. Look inside the web traffic: `python sniff.py data/office.pcap --port 80 --payload 64`.
5. Make the sample log: `python sniff.py data/office.pcap --payload 32 --log office-log.txt`.
6. Get one JSON object for a dashboard: `python sniff.py data/office.pcap --json --top 5`.
7. See the practice capture at a glance, with no log: `python sniff.py --demo`.
8. Listen live for 20 seconds, as administrator on Windows or with sudo on Linux: `python sniff.py --live --seconds 20 --log live-log.txt`.
9. Run the checks: `python check.py`.

## How I checked it

- `python check.py` runs the checks that came with the task.
- I read both practice captures, filtered the web traffic and made `office-log.txt`. The summary found 196 packets, the top talker, the odd packets and the port scan.

## Captures and privacy

office-log.txt is the log of the practice capture, which is made up: its internet addresses come from the ranges kept for documentation. I listen live only on my own computer and network. Live captures and their logs can hold private data, so the .gitignore keeps them out of this repository.

## What this project taught me

This project taught me how each network header is laid out and why byte order matters. The hardest part was parsing IPv4 options and fragments safely, and telling a cut-short packet from a broken one. Next I would add IPv6 and TCP stream reassembly.
