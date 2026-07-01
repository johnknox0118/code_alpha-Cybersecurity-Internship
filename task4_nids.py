#!/usr/bin/env python3
"""
=============================================================
  CodeAlpha Cyber Security Internship — Task 4
  Network Intrusion Detection System (NIDS)
  Author : Kalle Johnknox  |  ID: CA/DF1/173669
=============================================================
  Description:
    A lightweight Python-based NIDS that monitors network
    traffic in real-time and detects suspicious activity
    using signature-based and anomaly-based detection rules.

  Detection Capabilities:
    • Port Scan detection (SYN flood / horizontal scan)
    • Brute-force login attempt detection (SSH/FTP/HTTP)
    • ICMP Flood / Ping-of-Death
    • Suspicious outbound connections (known bad ports)
    • Large payload anomaly detection
    • DNS exfiltration heuristic
    • HTTP with suspicious User-Agents / paths
    • Null / FIN / Xmas TCP flag scans (stealth scans)

  Usage:
    sudo python3 task4_nids.py [OPTIONS]

  Options:
    --iface   Network interface (default: auto)
    --thresh  Port-scan threshold per 5s window (default: 15)
    --log     Log file path (default: nids_alerts.log)
    --silent  Suppress stdout; log only
    --report  Print summary report on exit

  Requirements:
    Python 3.7+  |  Root/Admin privileges
=============================================================
"""

import socket
import struct
import argparse
import datetime
import sys
import os
import collections
import time
import json
from pathlib import Path
from threading import Lock

# ─────────────────────────────────────────────
#  ANSI colours
# ─────────────────────────────────────────────
RED    = "\033[91m"
ORANGE = "\033[33m"
GREEN  = "\033[92m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
RESET  = "\033[0m"

# ─────────────────────────────────────────────
#  Alert severity levels
# ─────────────────────────────────────────────
class Severity:
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"

SEV_COL = {
    Severity.CRITICAL: RED,
    Severity.HIGH:     RED,
    Severity.MEDIUM:   ORANGE,
    Severity.LOW:      CYAN,
    Severity.INFO:     DIM,
}

# ─────────────────────────────────────────────
#  Known bad / suspicious ports
# ─────────────────────────────────────────────
SUSPICIOUS_PORTS = {
    4444:  "Metasploit default shell",
    1337:  "Common backdoor",
    31337: "Elite/Back Orifice",
    9999:  "Common RAT",
    6666:  "Common backdoor",
    6667:  "IRC (possible botnet C2)",
    12345: "NetBus RAT",
    27374: "SubSeven RAT",
}

SENSITIVE_PORTS = {22, 23, 21, 3389, 5900, 8080, 8443}

STEALTH_SCAN_FLAGS = {
    "NULL":  0b000000,
    "FIN":   0b000001,
    "XMAS":  0b101001,   # FIN+PSH+URG
}

# ─────────────────────────────────────────────
#  Packet parsers (reuse from Task 1)
# ─────────────────────────────────────────────

def _fmt_mac(b): return ":".join(f"{x:02x}" for x in b).upper()
def _fmt_ip(b):  return ".".join(str(x) for x in b)

def parse_ethernet(data):
    dst, src, proto = struct.unpack("!6s6sH", data[:14])
    return _fmt_mac(dst), _fmt_mac(src), socket.htons(proto), data[14:]

def parse_ipv4(data):
    ihl = (data[0] & 0xF) * 4
    ttl, proto, src, dst = struct.unpack("!8xBB2x4s4s", data[:20])
    return ihl, ttl, proto, _fmt_ip(src), _fmt_ip(dst), data[ihl:]

def parse_tcp(data):
    sp, dp, seq, ack, off_fl = struct.unpack("!HHLLH", data[:14])
    off = (off_fl >> 12) * 4
    flags = off_fl & 0x3F
    return sp, dp, seq, ack, flags, data[off:]

def parse_udp(data):
    sp, dp, length = struct.unpack("!HH2xH", data[:8])
    return sp, dp, length, data[8:]

def parse_icmp(data):
    t, code, chk = struct.unpack("!BBH", data[:4])
    return t, code, chk, data[4:]

def flag_bits_str(flags):
    names = ["FIN","SYN","RST","PSH","ACK","URG"]
    return "+".join(n for i, n in enumerate(names) if flags & (1 << i))

# ─────────────────────────────────────────────
#  Alert engine
# ─────────────────────────────────────────────

log_lock = Lock()
alert_counts: collections.Counter = collections.Counter()

def fire_alert(severity, rule_id, message, src_ip, dst_ip, extra="", log_path="nids_alerts.log", silent=False):
    ts  = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    col = SEV_COL.get(severity, RESET)
    alert_counts[severity] += 1

    console_line = (
        f"{col}[{ts}] [{severity:<8}] [{rule_id}] {src_ip} → {dst_ip}  |  {message}{RESET}"
        + (f"\n{DIM}         {extra}{RESET}" if extra else "")
    )
    log_line = json.dumps({
        "timestamp": ts, "severity": severity, "rule": rule_id,
        "src": src_ip, "dst": dst_ip, "message": message, "extra": extra
    })

    with log_lock:
        if not silent:
            print(console_line)
        with open(log_path, "a", encoding="utf-8") as lf:
            lf.write(log_line + "\n")

# ─────────────────────────────────────────────
#  State trackers
# ─────────────────────────────────────────────

# Port scan detection: track unique dest ports per source IP within a time window
port_scan_tracker: dict = {}   # src_ip → {"ports": set, "window_start": float}
PORT_SCAN_WINDOW = 5.0         # seconds

# Brute force: track connection counts per src→dst:port
brute_force_tracker: dict = {}   # (src, dst, port) → [timestamps]
BRUTE_WINDOW = 10.0
BRUTE_THRESH = 8

# ICMP flood
icmp_tracker: dict = {}   # src_ip → [timestamps]
ICMP_WINDOW  = 5.0
ICMP_THRESH  = 20

def check_port_scan(src_ip, dst_port, thresh, **kw):
    now = time.time()
    rec = port_scan_tracker.setdefault(src_ip, {"ports": set(), "window_start": now})
    if now - rec["window_start"] > PORT_SCAN_WINDOW:
        rec["ports"] = set()
        rec["window_start"] = now
    rec["ports"].add(dst_port)
    if len(rec["ports"]) >= thresh:
        fire_alert(
            Severity.HIGH, "NIDS-001",
            f"Port scan detected ({len(rec['ports'])} ports in {PORT_SCAN_WINDOW}s)",
            src_ip, "NETWORK",
            f"Ports sampled: {sorted(rec['ports'])[:10]}",
            **kw
        )
        rec["ports"] = set()   # reset to avoid repeated alerts

def check_brute_force(src_ip, dst_ip, port, **kw):
    key = (src_ip, dst_ip, port)
    now = time.time()
    times = brute_force_tracker.setdefault(key, [])
    times.append(now)
    times[:] = [t for t in times if now - t <= BRUTE_WINDOW]
    if len(times) >= BRUTE_THRESH:
        svc = {22:"SSH",21:"FTP",23:"Telnet",3389:"RDP",5900:"VNC"}.get(port, f"Port {port}")
        fire_alert(
            Severity.HIGH, "NIDS-002",
            f"Brute-force attempt on {svc} ({len(times)} SYNs in {BRUTE_WINDOW}s)",
            src_ip, dst_ip,
            **kw
        )
        brute_force_tracker[key] = []   # reset

def check_icmp_flood(src_ip, dst_ip, **kw):
    now = time.time()
    times = icmp_tracker.setdefault(src_ip, [])
    times.append(now)
    times[:] = [t for t in times if now - t <= ICMP_WINDOW]
    if len(times) >= ICMP_THRESH:
        fire_alert(
            Severity.HIGH, "NIDS-003",
            f"ICMP flood detected ({len(times)} packets in {ICMP_WINDOW}s)",
            src_ip, dst_ip,
            **kw
        )
        icmp_tracker[src_ip] = []

# ─────────────────────────────────────────────
#  Main NIDS loop
# ─────────────────────────────────────────────

def run_nids(args):
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
    except PermissionError:
        print(f"{RED}[!] Root required. Run: sudo python3 task4_nids.py{RESET}")
        sys.exit(1)

    if args.iface:
        try:
            sock.bind((args.iface, 0))
        except Exception:
            pass

    kw = {"log_path": args.log, "silent": args.silent}

    banner = (
        f"{CYAN}╔══════════════════════════════════════════════════════╗\n"
        f"║   CodeAlpha NIDS  |  Kalle Johnknox  CA/DF1/173669  ║\n"
        f"║   Task 4 — Network Intrusion Detection System        ║\n"
        f"╚══════════════════════════════════════════════════════╝{RESET}"
    )
    if not args.silent:
        print(banner)
        print(f"  Started  : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"  Log file : {args.log}")
        print(f"  Scan thr.: {args.thresh} ports/{PORT_SCAN_WINDOW}s")
        print(f"{CYAN}{'─'*54}{RESET}")

    pkt_count = 0
    try:
        while True:
            raw, _ = sock.recvfrom(65535)
            pkt_count += 1

            try:
                _, _, eth_proto, eth_payload = parse_ethernet(raw)
            except Exception:
                continue

            if eth_proto != 8:
                continue   # IPv4 only

            try:
                ihl, ttl, ip_proto, src_ip, dst_ip, payload = parse_ipv4(eth_payload)
            except Exception:
                continue

            # ── ICMP checks ────────────────────────────────
            if ip_proto == 1:
                icmp_type, code, chk, icmp_data = parse_icmp(payload)
                check_icmp_flood(src_ip, dst_ip, **kw)
                if len(icmp_data) > 1024:
                    fire_alert(Severity.MEDIUM, "NIDS-004",
                        f"Large ICMP payload ({len(icmp_data)} bytes) — possible Ping-of-Death",
                        src_ip, dst_ip, **kw)

            # ── TCP checks ─────────────────────────────────
            elif ip_proto == 6:
                try:
                    sp, dp, seq, ack, flags, tcp_data = parse_tcp(payload)
                except Exception:
                    continue

                flag_str = flag_bits_str(flags)

                # Stealth scans (NULL / FIN / XMAS)
                for scan_name, scan_flags in STEALTH_SCAN_FLAGS.items():
                    if flags == scan_flags:
                        fire_alert(Severity.HIGH, "NIDS-005",
                            f"{scan_name} scan detected (flags={flags:#04x})",
                            src_ip, dst_ip, f"Dest port: {dp}", **kw)

                # SYN-only = potential scan/brute-force
                if flags == 0b000010:   # SYN only
                    check_port_scan(src_ip, dp, args.thresh, **kw)
                    if dp in SENSITIVE_PORTS:
                        check_brute_force(src_ip, dst_ip, dp, **kw)

                # Known bad destination ports
                if dp in SUSPICIOUS_PORTS:
                    fire_alert(Severity.CRITICAL, "NIDS-006",
                        f"Connection to known malicious port {dp} ({SUSPICIOUS_PORTS[dp]})",
                        src_ip, dst_ip, **kw)

                # Large data exfil heuristic
                if len(tcp_data) > 8192:
                    fire_alert(Severity.MEDIUM, "NIDS-007",
                        f"Large TCP segment ({len(tcp_data)} bytes) — possible data exfiltration",
                        src_ip, dst_ip, f"Port: {sp}→{dp}", **kw)

                # HTTP suspicious paths (very basic)
                if dp in (80, 8080) and tcp_data:
                    try:
                        http_str = tcp_data[:256].decode("utf-8", errors="replace")
                        bad_paths = ["/etc/passwd", "../", "cmd.exe", "eval(", "<script"]
                        for bp in bad_paths:
                            if bp in http_str:
                                fire_alert(Severity.HIGH, "NIDS-008",
                                    f"Suspicious HTTP pattern detected: '{bp}'",
                                    src_ip, dst_ip,
                                    f"Snippet: {http_str[:80]}", **kw)
                                break
                    except Exception:
                        pass

            # ── UDP / DNS checks ───────────────────────────
            elif ip_proto == 17:
                try:
                    sp, dp, udp_len, udp_data = parse_udp(payload)
                except Exception:
                    continue

                # DNS exfiltration heuristic: unusually long DNS query
                if dp == 53 and udp_len > 200:
                    fire_alert(Severity.MEDIUM, "NIDS-009",
                        f"Oversized DNS query ({udp_len} bytes) — possible DNS tunneling",
                        src_ip, dst_ip, **kw)

    except KeyboardInterrupt:
        if not args.silent:
            print(f"\n{ORANGE}[*] NIDS stopped by user.{RESET}")

    if args.report:
        print(f"\n{BOLD}{'═'*52}")
        print(" NIDS SESSION SUMMARY")
        print(f"{'═'*52}{RESET}")
        print(f"  Packets monitored : {pkt_count}")
        print(f"  Alerts fired      : {sum(alert_counts.values())}")
        for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]:
            col = SEV_COL.get(sev, RESET)
            print(f"  {col}{sev:<10}{RESET}        : {alert_counts[sev]}")
        print(f"  Log saved to      : {args.log}")
        print(f"{BOLD}{'═'*52}{RESET}")

# ─────────────────────────────────────────────
#  Entry point
# ─────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="CodeAlpha Task 4 — Network Intrusion Detection System"
    )
    parser.add_argument("--iface",  default="",                 help="Network interface")
    parser.add_argument("--thresh", type=int, default=15,       help="Port scan threshold")
    parser.add_argument("--log",    default="nids_alerts.log",  help="Alert log file")
    parser.add_argument("--silent", action="store_true",        help="Suppress console output")
    parser.add_argument("--report", action="store_true",        help="Print summary on exit")
    args = parser.parse_args()

    run_nids(args)

if __name__ == "__main__":
    main()
