#!/usr/bin/env python3
"""
=============================================================
  CodeAlpha Cyber Security Internship — Task 1
  Basic Network Sniffer
  Author : Kalle Johnknox  |  ID: CA/DF1/173669
=============================================================
  Description:
    Captures live network packets using the socket library.
    Parses Ethernet, IP, TCP, UDP, and ICMP headers.
    Displays source/destination IPs, protocols, ports,
    and optional payload preview.

  Usage:
    sudo python3 task1_network_sniffer.py [OPTIONS]

  Options:
    --iface   Network interface  (default: auto-detect)
    --count   Number of packets  (default: 50, 0 = infinite)
    --proto   Filter: tcp/udp/icmp/all  (default: all)
    --save    Save output to a log file
    --verbose Show raw payload bytes

  Requirements:
    Python 3.7+  |  Root/Admin privileges
=============================================================
"""

import socket
import struct
import textwrap
import argparse
import datetime
import sys
import os
import binascii

# ─────────────────────────────────────────────
#  ANSI colour helpers
# ─────────────────────────────────────────────
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

def colour(text, col):
    return f"{col}{text}{RESET}"

# ─────────────────────────────────────────────
#  Packet parsers
# ─────────────────────────────────────────────

def parse_ethernet_frame(data):
    """Parse 14-byte Ethernet header."""
    dest_mac, src_mac, proto = struct.unpack("! 6s 6s H", data[:14])
    return (
        _format_mac(dest_mac),
        _format_mac(src_mac),
        socket.htons(proto),
        data[14:]
    )

def _format_mac(raw_bytes):
    return ":".join(f"{b:02x}" for b in raw_bytes).upper()

def parse_ipv4_packet(data):
    """Parse IPv4 header."""
    version_ihl = data[0]
    ihl = (version_ihl & 0xF) * 4          # header length in bytes
    ttl, proto, src, target = struct.unpack("! 8x B B 2x 4s 4s", data[:20])
    return (
        ihl,
        ttl,
        proto,
        _format_ip(src),
        _format_ip(target),
        data[ihl:]
    )

def _format_ip(raw_bytes):
    return ".".join(str(b) for b in raw_bytes)

def parse_icmp_segment(data):
    icmp_type, code, checksum = struct.unpack("! B B H", data[:4])
    return icmp_type, code, checksum, data[4:]

def parse_tcp_segment(data):
    src_port, dest_port, sequence, ack, offset_flags = struct.unpack(
        "! H H L L H", data[:14]
    )
    offset = (offset_flags >> 12) * 4
    flag_urg = (offset_flags & 0x0020) >> 5
    flag_ack = (offset_flags & 0x0010) >> 4
    flag_psh = (offset_flags & 0x0008) >> 3
    flag_rst = (offset_flags & 0x0004) >> 2
    flag_syn = (offset_flags & 0x0002) >> 1
    flag_fin =  offset_flags & 0x0001
    flags = {
        "URG": flag_urg, "ACK": flag_ack, "PSH": flag_psh,
        "RST": flag_rst, "SYN": flag_syn, "FIN": flag_fin
    }
    return src_port, dest_port, sequence, ack, flags, data[offset:]

def parse_udp_segment(data):
    src_port, dest_port, length = struct.unpack("! H H 2x H", data[:8])
    return src_port, dest_port, length, data[8:]

# ─────────────────────────────────────────────
#  Display helpers
# ─────────────────────────────────────────────

def format_payload(data, max_bytes=64):
    """Hex + ASCII side-by-side dump (like Wireshark)."""
    if not data:
        return "  (empty)"
    data = data[:max_bytes]
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i+16]
        hex_part  = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"  {i:04x}  {hex_part:<48}  {ascii_part}")
    if len(data) == max_bytes and len(data) < len(data):
        lines.append("  ...")
    return "\n".join(lines)

def flag_str(flags):
    return " ".join(k for k, v in flags.items() if v)

# ─────────────────────────────────────────────
#  Packet counter & stats
# ─────────────────────────────────────────────
stats = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0, "TOTAL": 0}

def print_summary():
    print(colour("\n════════════════════ SESSION SUMMARY ════════════════════", BOLD))
    print(f"  Total packets : {stats['TOTAL']}")
    print(f"  TCP           : {stats['TCP']}")
    print(f"  UDP           : {stats['UDP']}")
    print(f"  ICMP          : {stats['ICMP']}")
    print(f"  Other         : {stats['OTHER']}")
    print(colour("═" * 57, BOLD))

# ─────────────────────────────────────────────
#  Main sniffer loop
# ─────────────────────────────────────────────

def sniff(args, log_file=None):
    try:
        conn = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
    except PermissionError:
        print(colour("[!] Root privileges required. Run: sudo python3 task1_network_sniffer.py", RED))
        sys.exit(1)
    except AttributeError:
        # Windows fallback
        try:
            host = socket.gethostbyname(socket.gethostname())
            conn = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            conn.bind((host, 0))
            conn.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            conn.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        except Exception as e:
            print(colour(f"[!] Could not open raw socket: {e}", RED))
            sys.exit(1)

    if args.iface:
        try:
            conn.bind((args.iface, 0))
        except Exception:
            pass  # silently ignore if bind not supported

    banner = (
        colour("╔══════════════════════════════════════════════════╗\n", CYAN) +
        colour("║   CodeAlpha Network Sniffer  |  Kalle Johnknox   ║\n", CYAN) +
        colour("║   CA/DF1/173669              |  Task 1           ║\n", CYAN) +
        colour("╚══════════════════════════════════════════════════╝", CYAN)
    )
    print(banner)
    print(f"  Started : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Filter  : {args.proto.upper()}")
    print(f"  Count   : {'∞' if args.count == 0 else args.count}")
    print(colour("─" * 52, CYAN))

    pkt_num = 0
    proto_filter = args.proto.lower()

    try:
        while True:
            raw_data, addr = conn.recvfrom(65535)
            stats["TOTAL"] += 1

            # ── Ethernet frame ──────────────────────────────
            try:
                dest_mac, src_mac, eth_proto, eth_payload = parse_ethernet_frame(raw_data)
            except Exception:
                continue

            # Only handle IPv4 (0x0800 = 2048)
            if eth_proto != 8:
                stats["OTHER"] += 1
                continue

            # ── IPv4 header ─────────────────────────────────
            try:
                ihl, ttl, ip_proto, src_ip, dest_ip, ip_payload = parse_ipv4_packet(eth_payload)
            except Exception:
                stats["OTHER"] += 1
                continue

            ts = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]

            # ── Protocol dispatch ────────────────────────────
            if ip_proto == 1:   # ICMP
                stats["ICMP"] += 1
                if proto_filter not in ("all", "icmp"):
                    continue
                icmp_type, code, checksum, payload = parse_icmp_segment(ip_payload)
                line = (
                    colour(f"[{ts}]", YELLOW) +
                    colour(" ICMP ", RED) +
                    f"{src_ip} → {dest_ip}  "
                    f"Type:{icmp_type} Code:{code} Chk:0x{checksum:04x}"
                )
                print(line)
                if args.verbose and payload:
                    print(format_payload(payload))

            elif ip_proto == 6:  # TCP
                stats["TCP"] += 1
                if proto_filter not in ("all", "tcp"):
                    continue
                try:
                    sp, dp, seq, ack, flags, payload = parse_tcp_segment(ip_payload)
                except Exception:
                    continue
                fs = flag_str(flags) or "-"
                line = (
                    colour(f"[{ts}]", YELLOW) +
                    colour(" TCP  ", GREEN) +
                    f"{src_ip}:{sp} → {dest_ip}:{dp}  "
                    f"Flags:[{fs}] Seq:{seq} Ack:{ack} TTL:{ttl}"
                )
                print(line)
                if args.verbose and payload:
                    print(format_payload(payload))

            elif ip_proto == 17:  # UDP
                stats["UDP"] += 1
                if proto_filter not in ("all", "udp"):
                    continue
                try:
                    sp, dp, length, payload = parse_udp_segment(ip_payload)
                except Exception:
                    continue
                line = (
                    colour(f"[{ts}]", YELLOW) +
                    colour(" UDP  ", CYAN) +
                    f"{src_ip}:{sp} → {dest_ip}:{dp}  "
                    f"Len:{length} TTL:{ttl}"
                )
                print(line)
                if args.verbose and payload:
                    print(format_payload(payload))

            else:
                stats["OTHER"] += 1
                if proto_filter != "all":
                    continue
                line = (
                    colour(f"[{ts}]", YELLOW) +
                    f" PROTO={ip_proto}  {src_ip} → {dest_ip}  TTL:{ttl}"
                )
                print(line)

            # Write to log
            if log_file:
                log_file.write(line + "\n")

            pkt_num += 1
            if args.count != 0 and pkt_num >= args.count:
                break

    except KeyboardInterrupt:
        print(colour("\n[*] Capture stopped by user (Ctrl+C)", YELLOW))

    print_summary()

# ─────────────────────────────────────────────
#  Entry point
# ─────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="CodeAlpha Task 1 — Basic Network Sniffer (Kalle Johnknox)"
    )
    parser.add_argument("--iface",   default="",    help="Network interface (e.g. eth0)")
    parser.add_argument("--count",   type=int, default=50, help="Packets to capture (0=infinite)")
    parser.add_argument("--proto",   default="all", choices=["all","tcp","udp","icmp"],
                        help="Protocol filter")
    parser.add_argument("--save",    action="store_true", help="Save output to sniffer_log.txt")
    parser.add_argument("--verbose", action="store_true", help="Show raw payload hex dump")
    args = parser.parse_args()

    log_file = None
    if args.save:
        log_file = open("sniffer_log.txt", "w")
        print(colour("[+] Logging to sniffer_log.txt", GREEN))

    try:
        sniff(args, log_file)
    finally:
        if log_file:
            log_file.close()

if __name__ == "__main__":
    main()
