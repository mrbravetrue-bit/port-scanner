"""
advisories.py
Lightweight, informational-only rule set that flags common security
misconfigurations based on open ports and service banners. This does NOT
contain exploit code — it only surfaces general hardening advice, the same
kind of information a vulnerability scanner's summary report would show.
"""

RISKY_PORTS = {
    21: "FTP often transmits credentials in plaintext — prefer SFTP/FTPS.",
    23: "Telnet transmits everything unencrypted, including passwords — use SSH instead.",
    111: "RPCbind is frequently used in reconnaissance/amplification — restrict exposure.",
    139: "NetBIOS/SMBv1 exposure is commonly targeted — disable SMBv1, restrict to LAN.",
    445: "SMB exposed to the internet is a common ransomware entry point — firewall it off.",
    3389: "RDP exposed to the internet is a top brute-force/ransomware target — use a VPN + MFA.",
    5900: "VNC often has weak/no authentication by default — restrict access and set a strong password.",
    6379: "Redis has no auth by default in many setups — bind to localhost or enable requirepass.",
    27017: "MongoDB has historically shipped with no auth by default — verify authentication is enabled.",
}


def evaluate_open_ports(open_ports):
    """Given the scanner's list of open-port dicts, returns advisory notes.
    Purely informational hardening guidance — no exploit or attack detail.
    """
    findings = []
    for entry in open_ports:
        port = entry["port"]
        note = RISKY_PORTS.get(port)
        if note:
            findings.append({
                "port": port,
                "service": entry["service"],
                "severity": "MEDIUM" if port not in (23, 445, 3389) else "HIGH",
                "advisory": note,
            })

        banner = (entry.get("banner") or "").lower()
        if banner:
            if "220" in banner and "ftp" in banner and "vsftpd 2.3.4" not in banner:
                pass  # placeholder: real banner-version matching would go here
            if "anonymous" in banner:
                findings.append({
                    "port": port,
                    "service": entry["service"],
                    "severity": "HIGH",
                    "advisory": "Anonymous access appears to be permitted — verify this is intended.",
                })
    return findings
