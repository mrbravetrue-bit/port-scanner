# Port & Advisory Scanner

A multi-threaded TCP port scanner with banner grabbing and a rule-based
hardening advisory engine — built as a companion project to
[siem-lite-dashboard](../siem-lite-dashboard), covering the offensive/recon
side of the security workflow this time instead of the detection side.

![python](https://img.shields.io/badge/python-3.10+-blue?style=flat-square)
![license](https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square)

> ⚠️ **Legal & ethical use only.** Only scan hosts you own or have explicit
> written authorization to test (e.g. your own home lab, a CTF target, or a
> client engagement with signed scope). Unauthorized scanning may be illegal
> in your jurisdiction. This tool contains no exploit code — it only reports
> open ports, banners, and general hardening advice.

## What it does

1. **`scanner.py`** — concurrently probes a target across a port list
   (default: ~25 common ports), grabs service banners where available.
2. **`advisories.py`** — informational rule set that flags commonly
   risky exposures (e.g. Telnet, SMB, RDP open to the internet, Redis/Mongo
   without auth) with general hardening guidance. No exploit or attack code.
3. **`report.py`** — renders results into a standalone, terminal-themed
   HTML report.
4. **`main.py`** — CLI with a live progress bar and colored terminal output.

## Quick start

```bash
cd src
python3 main.py 127.0.0.1                     # scan common ports
python3 main.py 127.0.0.1 --ports 1-1000       # scan a custom range
python3 main.py 127.0.0.1 --ports 22,80,443    # scan specific ports
python3 main.py 127.0.0.1 --report             # also generate an HTML report
```

No external dependencies — pure Python standard library (`socket`,
`concurrent.futures`, `argparse`).

## Example output

```
[*] Target: 127.0.0.1 (127.0.0.1)
[*] Scanning 25 port(s)...

[+] Scan complete — 2 open port(s) found

      22/tcp  open  SSH          (SSH-2.0-OpenSSH_8.9)
      80/tcp  open  HTTP

[!] Hardening advisories:
  [MEDIUM] port 22 (SSH): ...
```

## Why this project

Demonstrates:
- Concurrent network programming (`ThreadPoolExecutor` + raw sockets)
- Reconnaissance fundamentals (port scanning, banner grabbing)
- Translating raw scan data into actionable, non-exploit hardening advice
- CLI/UX polish (progress bars, color output, exportable reports)

## Roadmap / ideas for v2

- [ ] UDP scanning support
- [ ] Service-version fingerprinting against a local CVE feed (informational only)
- [ ] JSON output mode for piping into other tools
- [ ] Rate-limiting / stealth timing options for lab use

## License

MIT
