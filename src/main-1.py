"""
main.py
CLI entry point for the port scanner.

⚠️ Only scan hosts you own or are explicitly authorized to test.

Usage:
    python3 main.py <host> [--ports 1-1000] [--report]

Examples:
    python3 main.py 127.0.0.1
    python3 main.py scanme.nmap.org --report
"""
import argparse
import sys
import scanner
import advisories
import report

GREEN = "\033[92m"
DIM = "\033[2m"
RED = "\033[91m"
YELLOW = "\033[93m"
RESET = "\033[0m"
BOLD = "\033[1m"

BANNER = rf"""{GREEN}{BOLD}
 ____            _         ____
|  _ \ ___  _ __| |_ ___  / ___|  ___ __ _ _ __
| |_) / _ \| '__| __/ __| \___ \ / __/ _` | '_ \
|  __/ (_) | |  | |_\__ \  ___) | (_| (_| | | | |
|_|   \___/|_|   \__|___/ |____/ \___\__,_|_| |_|
{RESET}{DIM}         lightweight port & advisory scanner{RESET}
"""


def parse_port_range(spec):
    if not spec:
        return None
    if "-" in spec:
        start, end = spec.split("-")
        return list(range(int(start), int(end) + 1))
    return [int(p) for p in spec.split(",")]


def print_progress(scanned, total):
    pct = int((scanned / total) * 100)
    bar_len = 30
    filled = int(bar_len * scanned / total)
    bar = "█" * filled + "░" * (bar_len - filled)
    sys.stdout.write(f"\r{GREEN}[{bar}] {pct}% ({scanned}/{total}){RESET}")
    sys.stdout.flush()
    if scanned == total:
        print()


def main():
    parser_ = argparse.ArgumentParser(description="SIEM-lite Port & Advisory Scanner")
    parser_.add_argument("host", help="Target hostname or IP (must be authorized)")
    parser_.add_argument("--ports", help="Port range, e.g. 1-1000 or 22,80,443", default=None)
    parser_.add_argument("--report", action="store_true", help="Generate an HTML report")
    parser_.add_argument("--timeout", type=float, default=0.6, help="Per-port timeout in seconds")
    args = parser_.parse_args()

    print(BANNER)
    print(f"{DIM}⚠ Only scan systems you own or are authorized to test.{RESET}\n")

    ip = scanner.resolve_host(args.host)
    if not ip:
        print(f"{RED}[!] Could not resolve host: {args.host}{RESET}")
        sys.exit(1)

    print(f"{GREEN}[*]{RESET} Target: {args.host} ({ip})")
    ports = parse_port_range(args.ports)
    port_count = len(ports) if ports else len(scanner.COMMON_PORTS)
    print(f"{GREEN}[*]{RESET} Scanning {port_count} port(s)...\n")

    result = scanner.scan_host(ip, ports=ports, timeout=args.timeout, progress_cb=print_progress)

    print(f"\n{BOLD}{GREEN}[+] Scan complete — {len(result['open_ports'])} open port(s) found{RESET}\n")
    for p in result["open_ports"]:
        banner_txt = f" {DIM}({p['banner'][:60]}){RESET}" if p["banner"] else ""
        print(f"  {GREEN}{p['port']:>6}/tcp{RESET}  open  {p['service']:<12}{banner_txt}")

    findings = advisories.evaluate_open_ports(result["open_ports"])
    if findings:
        print(f"\n{YELLOW}{BOLD}[!] Hardening advisories:{RESET}")
        for f in findings:
            color = RED if f["severity"] == "HIGH" else YELLOW
            print(f"  {color}[{f['severity']}]{RESET} port {f['port']} ({f['service']}): {f['advisory']}")
    else:
        print(f"\n{GREEN}[+] No common misconfigurations flagged by the ruleset.{RESET}")

    if args.report:
        path = report.generate_html_report(args.host, ip, result, findings)
        print(f"\n{GREEN}[*] HTML report written to: {path}{RESET}")


if __name__ == "__main__":
    main()
