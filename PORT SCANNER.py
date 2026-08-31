#!/usr/bin/env python3
"""
Port Scanner & Service Identifier
----------------------------------
A foundational security-audit tool for scanning a target host for open
TCP ports and fingerprinting the services running on them.

Two scan engines:
  1. Connect scan (default) - uses the standard `socket` library.
     Completes a full TCP handshake. Works without root/admin privileges.
  2. SYN scan (--syn)        - uses Scapy to send raw SYN packets and
     inspect the response without completing the handshake ("half-open"
     scan). Faster and stealthier, but requires root/admin privileges
     and a raw-socket-capable environment.

Usage examples:
  python3 scanner.py 192.168.1.10
  python3 scanner.py scanme.nmap.org -p 1-1000
  python3 scanner.py 10.0.0.5 -p 22,80,443,8080 --threads 200
  sudo python3 scanner.py 10.0.0.5 --syn -p 1-1024

IMPORTANT: Only scan systems you own or have explicit written authorization
to test. Unauthorized scanning may violate laws such as the U.S. Computer
Fraud and Abuse Act or equivalent legislation elsewhere.
"""

import argparse
import ipaddress
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

# ---------------------------------------------------------------------------
# Common port -> service name map, used as a fallback / hint alongside the
# banner-grabbing logic below. This mirrors the well-known IANA assignments
# for the ports people care about most during an audit.
# ---------------------------------------------------------------------------
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP", 110: "POP3",
    111: "RPCbind", 119: "NNTP", 123: "NTP", 135: "MSRPC",
    137: "NetBIOS-NS", 138: "NetBIOS-DGM", 139: "NetBIOS-SSN",
    143: "IMAP", 161: "SNMP", 162: "SNMP-trap", 179: "BGP",
    194: "IRC", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 514: "Syslog", 515: "LPD", 587: "SMTP-submission",
    631: "IPP", 636: "LDAPS", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1521: "Oracle-DB", 1723: "PPTP", 2049: "NFS",
    3306: "MySQL", 3389: "RDP", 5060: "SIP", 5432: "PostgreSQL",
    5900: "VNC", 5985: "WinRM-HTTP", 5986: "WinRM-HTTPS",
    6379: "Redis", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt",
    9200: "Elasticsearch", 27017: "MongoDB",
}


def parse_ports(port_str):
    """Turn '22,80,1000-1010' into a sorted list of unique ints."""
    ports = set()
    for chunk in port_str.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start, end = chunk.split("-")
            start, end = int(start), int(end)
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            ports.add(int(chunk))
    return sorted(p for p in ports if 0 < p <= 65535)


def resolve_target(target):
    """Resolve a hostname to an IP, or validate an existing IP."""
    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        try:
            return socket.gethostbyname(target)
        except socket.gaierror:
            print(f"[!] Could not resolve host: {target}")
            sys.exit(1)


def grab_banner(sock, port):
    """
    Try to identify the service on an open port.
    Some services (HTTP, SMTP, FTP, SSH) announce themselves as soon as
    you connect, or respond predictably to a nudge. This function tries
    a couple of light-touch approaches and falls back to the well-known
    port table if nothing is returned.
    """
    try:
        sock.settimeout(1.5)
        # HTTP-like ports need a nudge; others often banner on connect.
        if port in (80, 8080, 8000, 8888):
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        banner = sock.recv(256).decode(errors="ignore").strip()
        if banner:
            # Keep it short and single-line for clean table output.
            first_line = banner.splitlines()[0][:80]
            return first_line
    except (socket.timeout, ConnectionResetError, OSError):
        pass
    return COMMON_PORTS.get(port, "unknown")


def connect_scan_port(ip, port, timeout):
    """Attempt a full TCP connect() to a single port. Returns result dict or None."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            if result == 0:
                service = grab_banner(sock, port)
                return {"port": port, "service": service}
    except (socket.timeout, OSError):
        pass
    return None


def run_connect_scan(ip, ports, timeout, max_threads):
    """Multi-threaded TCP connect scan across the given ports."""
    open_ports = []
    total = len(ports)
    completed = 0

    print(f"[*] Connect scan: {total} ports, {max_threads} threads, {timeout}s timeout")

    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = {executor.submit(connect_scan_port, ip, p, timeout): p for p in ports}
        for future in as_completed(futures):
            completed += 1
            if completed % 200 == 0 or completed == total:
                print(f"    ... {completed}/{total} ports checked", end="\r")
            res = future.result()
            if res:
                open_ports.append(res)

    print()  # newline after progress line
    return sorted(open_ports, key=lambda r: r["port"])


def run_syn_scan(ip, ports, timeout):
    """
    Half-open SYN scan using Scapy. Sends a SYN, and classifies the port
    based on the response:
      SYN-ACK       -> open   (we then send a RST to tear down cleanly)
      RST           -> closed
      no response   -> filtered (likely dropped by a firewall)
    Requires root/admin privileges to craft raw packets.
    """
    from scapy.all import IP, TCP, sr1, RandShort  # local import: optional dep

    open_ports = []
    total = len(ports)

    print(f"[*] SYN scan: {total} ports, {timeout}s timeout per probe (requires root)")

    for i, port in enumerate(ports, 1):
        if i % 200 == 0 or i == total:
            print(f"    ... {i}/{total} ports checked", end="\r")

        src_port = RandShort()
        pkt = IP(dst=ip) / TCP(sport=src_port, dport=port, flags="S")
        resp = sr1(pkt, timeout=timeout, verbose=0)

        if resp is None:
            continue  # filtered / no response, skip
        elif resp.haslayer(TCP):
            flags = resp.getlayer(TCP).flags
            if flags == 0x12:  # SYN-ACK
                # Tear down the half-open connection politely.
                rst = IP(dst=ip) / TCP(sport=src_port, dport=port, flags="R")
                sr1(rst, timeout=timeout, verbose=0)
                service = COMMON_PORTS.get(port, "unknown")
                open_ports.append({"port": port, "service": service})
            # flags == 0x14 (RST-ACK) means closed; nothing to record.

    print()
    return sorted(open_ports, key=lambda r: r["port"])


def print_report(target, ip, open_ports, elapsed):
    print("\n" + "=" * 60)
    print(f"  Scan report for {target} ({ip})")
    print(f"  Completed at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} "
          f"in {elapsed:.2f}s")
    print("=" * 60)

    if not open_ports:
        print("  No open ports found in the given range.")
    else:
        print(f"  {'PORT':<10}{'STATE':<10}{'SERVICE'}")
        print(f"  {'-'*8:<10}{'-'*8:<10}{'-'*20}")
        for entry in open_ports:
            print(f"  {entry['port']:<10}{'open':<10}{entry['service']}")
        print(f"\n  {len(open_ports)} open port(s) found.")
    print("=" * 60 + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="Port scanner and service identifier for security audits.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Only scan hosts you own or are explicitly authorized to test."
    )
    parser.add_argument("target", help="Target IP address or hostname")
    parser.add_argument("-p", "--ports", default="1-1024",
                         help="Ports to scan, e.g. '22,80,443' or '1-1024' (default: 1-1024)")
    parser.add_argument("--syn", action="store_true",
                         help="Use Scapy SYN (half-open) scan instead of full connect scan. Requires root.")
    parser.add_argument("-t", "--timeout", type=float, default=1.0,
                         help="Per-port timeout in seconds (default: 1.0)")
    parser.add_argument("--threads", type=int, default=100,
                         help="Thread count for connect scan (default: 100)")

    args = parser.parse_args()

    ip = resolve_target(args.target)
    ports = parse_ports(args.ports)

    if not ports:
        print("[!] No valid ports to scan.")
        sys.exit(1)

    print(f"[*] Target: {args.target} ({ip})")

    start = time.time()

    if args.syn:
        try:
            import os
            if hasattr(os, "geteuid") and os.geteuid() != 0:
                print("[!] SYN scan requires root privileges. Re-run with sudo, "
                      "or drop --syn to use the connect scan instead.")
                sys.exit(1)
            open_ports = run_syn_scan(ip, ports, args.timeout)
        except ImportError:
            print("[!] Scapy is not installed. Install it with: pip install scapy")
            sys.exit(1)
    else:
        open_ports = run_connect_scan(ip, ports, args.timeout, args.threads)

    elapsed = time.time() - start
    print_report(args.target, ip, open_ports, elapsed)


if __name__ == "__main__":
    main()
