"""
scanner.py
Multi-threaded TCP port scanner with banner grabbing.

⚠️ LEGAL / ETHICAL NOTICE
Only scan hosts you own or have explicit written permission to test.
Unauthorized scanning of systems you don't control may be illegal in your
jurisdiction. This tool is for learning, home-lab, and authorized
pentest/CTF use only.
"""
import socket
import concurrent.futures
import datetime

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPCbind", 135: "MSRPC",
    139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    993: "IMAPS", 995: "POP3S", 1723: "PPTP", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}


def grab_banner(sock):
    try:
        sock.settimeout(1.0)
        banner = sock.recv(256).decode(errors="ignore").strip()
        return banner if banner else None
    except Exception:
        return None


def scan_port(host, port, timeout=0.6):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            if result == 0:
                banner = grab_banner(sock)
                return {
                    "port": port,
                    "state": "open",
                    "service": COMMON_PORTS.get(port, "unknown"),
                    "banner": banner,
                }
    except Exception:
        pass
    return None


def scan_host(host, ports=None, max_workers=100, timeout=0.6, progress_cb=None):
    """Scans `host` across `ports` (defaults to COMMON_PORTS) concurrently.
    Returns list of open-port result dicts, sorted by port number.
    """
    ports = ports or list(COMMON_PORTS.keys())
    open_ports = []
    scanned = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(scan_port, host, p, timeout): p for p in ports}
        for future in concurrent.futures.as_completed(futures):
            scanned += 1
            if progress_cb:
                progress_cb(scanned, len(ports))
            result = future.result()
            if result:
                open_ports.append(result)

    open_ports.sort(key=lambda r: r["port"])
    return {
        "host": host,
        "scanned_at": datetime.datetime.now().isoformat(),
        "ports_scanned": len(ports),
        "open_ports": open_ports,
    }


def resolve_host(target):
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        return None
