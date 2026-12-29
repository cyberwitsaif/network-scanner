#!/usr/bin/env python3
"""Network Scanner — defensive educational tool by Cyberwithsaif.

TCP connect scan of hosts YOU own or are authorised to test.
Usage: python3 network_scanner.py <host> [--ports 22,80,443] [--banner]
       python3 network_scanner.py 127.0.0.1
"""
import argparse
import socket
import sys
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    993: "IMAPS", 995: "POP3S", 1723: "PPTP", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}
RISKY = {23: "Telnet is plaintext — disable it",
         445: "SMB exposed — ransomware favourite",
         3389: "RDP exposed — brute-force target, put behind VPN/MFA",
         6379: "Redis often has no auth by default",
         27017: "MongoDB often exposed without auth"}


def scan_port(host, port, timeout, banner):
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            data = ""
            if banner:
                s.settimeout(0.6)
                try:
                    s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                    data = s.recv(120).decode(errors="ignore").splitlines()[0][:80]
                except Exception:
                    data = ""
            return port, True, data
    except Exception:
        return port, False, ""


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("host", help="Hostname or IP you own / may test")
    ap.add_argument("--ports", help="Comma list, e.g. 22,80,443 (default: common ports)")
    ap.add_argument("--timeout", type=float, default=0.8)
    ap.add_argument("--banner", action="store_true", help="Try to grab a service banner")
    args = ap.parse_args(argv)

    print("=" * 62)
    print("AUTHORISED USE ONLY: scan systems you own or have written")
    print("permission to test. Scanning others may be illegal.")
    print("=" * 62)
    try:
        ip = socket.gethostbyname(args.host)
    except socket.gaierror as e:
        print(f"Cannot resolve {args.host}: {e}")
        return 1
    ports = ([int(x) for x in args.ports.split(",")] if args.ports
             else sorted(COMMON_PORTS))
    print(f"Scanning {args.host} ({ip}) — {len(ports)} ports\n")
    with ThreadPoolExecutor(max_workers=50) as ex:
        results = sorted(ex.map(
            lambda p: scan_port(ip, p, args.timeout, args.banner), ports))
    open_ports = [r for r in results if r[1]]
    for port, _, banner in open_ports:
        print(f"  {port:<6} OPEN   {COMMON_PORTS.get(port, 'unknown'):<12} {banner}")
        if port in RISKY:
            print(f"         [!] {RISKY[port]}")
    print(f"\nDone: {len(open_ports)} open / {len(ports)} scanned.")
    if not open_ports:
        print("No open ports found in the scanned set — good attack-surface hygiene.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
