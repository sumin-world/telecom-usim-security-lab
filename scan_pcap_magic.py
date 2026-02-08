#!/usr/bin/env python3
"""
BPFDoor Magic Packet Scanner

Analyzes PCAP files (or raw packet bytes) for BPFDoor activation packet signatures.

BPFDoor uses "magic packets" containing specific byte sequences to activate
the backdoor without creating normal network connections. This scanner
searches for known magic values in packet payloads.

Known magic values (from Trend Micro 2025 analysis):
  - TCP: 0x5293  (at specific offset in TCP payload)
  - UDP: 0x7255  (in UDP payload)
  - ICMP: 0x7255 (in ICMP payload data)

The activation packet structure typically contains:
  [magic_value (2 bytes)] [command_string] [password/auth] [attacker_ip] [attacker_port]

Command strings observed:
  - "justforfun"  (legacy)
  - "justrobot"   (2025 variant)
  - "socket"      (legacy)

2025 variant uses MD5(packet_string + "I5*AYbs@LdaWbsO") for authentication
instead of plain-text command strings.

Usage:
  python3 scan_pcap_magic.py --pcap capture.pcap
  python3 scan_pcap_magic.py --demo  (generates and scans a test packet)

DISCLAIMER: Educational tool for network defenders. No exploitation capability.
"""

from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


# ──────────────────────────────────────────────
# BPFDoor magic signatures
# ──────────────────────────────────────────────

# Magic values observed in BPFDoor traffic
TCP_MAGIC = 0x5293
UDP_MAGIC = 0x7255
ICMP_MAGIC = 0x7255

# Known command strings (legacy variants)
LEGACY_COMMANDS: set[bytes] = {
    b"justforfun",
    b"justrobot",
    b"socket",
}

# Fixed key used in 2025 variant for MD5 authentication
VARIANT_2025_FIXED_KEY = b"I5*AYbs@LdaWbsO"

# All magic values as bytes (big-endian and little-endian)
MAGIC_SIGNATURES: list[tuple[bytes, str]] = [
    (struct.pack(">H", TCP_MAGIC), f"TCP magic 0x{TCP_MAGIC:04X} (big-endian)"),
    (struct.pack("<H", TCP_MAGIC), f"TCP magic 0x{TCP_MAGIC:04X} (little-endian)"),
    (struct.pack(">H", UDP_MAGIC), f"UDP/ICMP magic 0x{UDP_MAGIC:04X} (big-endian)"),
    (struct.pack("<H", UDP_MAGIC), f"UDP/ICMP magic 0x{UDP_MAGIC:04X} (little-endian)"),
]


@dataclass
class PacketMatch:
    offset: int              # Byte offset in file/stream
    magic_type: str          # Which magic was matched
    context_hex: str         # Surrounding bytes in hex
    context_ascii: str       # ASCII-printable representation
    command_found: str = ""  # If a command string was nearby


# ──────────────────────────────────────────────
# Scanning functions
# ──────────────────────────────────────────────

def scan_bytes_for_magic(data: bytes, source_label: str = "data") -> list[PacketMatch]:
    """
    Scan raw bytes for BPFDoor magic values and command strings.
    Returns list of matches with context.
    """
    matches: list[PacketMatch] = []

    for magic_bytes, magic_label in MAGIC_SIGNATURES:
        start = 0
        while True:
            idx = data.find(magic_bytes, start)
            if idx == -1:
                break

            # Extract context window (32 bytes before and after)
            ctx_start = max(0, idx - 16)
            ctx_end = min(len(data), idx + 16 + len(magic_bytes))
            context = data[ctx_start:ctx_end]

            context_hex = context.hex()
            context_ascii = "".join(
                chr(b) if 32 <= b < 127 else "." for b in context
            )

            # Check for nearby command strings
            nearby_window = data[max(0, idx - 64):min(len(data), idx + 64)]
            command_found = ""
            for cmd in LEGACY_COMMANDS:
                if cmd in nearby_window:
                    command_found = cmd.decode("ascii", errors="replace")
                    break

            matches.append(PacketMatch(
                offset=idx,
                magic_type=magic_label,
                context_hex=context_hex,
                context_ascii=context_ascii,
                command_found=command_found,
            ))

            start = idx + 1

    # Also scan for legacy command strings independently
    for cmd in LEGACY_COMMANDS:
        start = 0
        while True:
            idx = data.find(cmd, start)
            if idx == -1:
                break

            # Check if this wasn't already caught with a magic value
            already_found = any(
                abs(m.offset - idx) < 64 and m.command_found
                for m in matches
            )

            if not already_found:
                ctx_start = max(0, idx - 8)
                ctx_end = min(len(data), idx + len(cmd) + 8)
                context = data[ctx_start:ctx_end]

                matches.append(PacketMatch(
                    offset=idx,
                    magic_type="command_string",
                    context_hex=context.hex(),
                    context_ascii="".join(
                        chr(b) if 32 <= b < 127 else "." for b in context
                    ),
                    command_found=cmd.decode("ascii"),
                ))

            start = idx + 1

    return matches


def parse_pcap_global_header(data: bytes) -> Optional[tuple[bool, int]]:
    """
    Parse PCAP global header.
    Returns (is_big_endian, link_type) or None if not valid PCAP.

    PCAP format:
      magic: 0xa1b2c3d4 (little-endian) or 0xd4c3b2a1 (big-endian)
      version_major: 2 bytes
      version_minor: 2 bytes
      thiszone: 4 bytes
      sigfigs: 4 bytes
      snaplen: 4 bytes
      link_type: 4 bytes (1 = Ethernet)
    """
    if len(data) < 24:
        return None

    magic = struct.unpack("<I", data[:4])[0]
    if magic == 0xa1b2c3d4:
        endian = "<"
    elif magic == 0xd4c3b2a1:
        endian = ">"
    else:
        return None

    link_type = struct.unpack(f"{endian}I", data[20:24])[0]
    return (endian == ">", link_type)


def scan_pcap_file(filepath: Path) -> list[PacketMatch]:
    """
    Parse a PCAP file and scan each packet's payload for BPFDoor signatures.

    Supports standard libpcap format (not pcapng).
    For simplicity, scans raw packet bytes including headers.
    """
    data = filepath.read_bytes()

    header_info = parse_pcap_global_header(data)
    if header_info is None:
        print(f"  Warning: {filepath} is not a valid PCAP file")
        print(f"  Falling back to raw byte scan...")
        return scan_bytes_for_magic(data, str(filepath))

    is_big_endian, link_type = header_info
    endian = ">" if is_big_endian else "<"

    print(f"  PCAP format: {'big' if is_big_endian else 'little'}-endian, link_type={link_type}")

    all_matches: list[PacketMatch] = []
    offset = 24  # Skip global header
    pkt_num = 0

    while offset + 16 <= len(data):
        # Parse packet header
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(
            f"{endian}IIII", data[offset:offset + 16]
        )
        pkt_start = offset + 16
        pkt_end = pkt_start + incl_len

        if pkt_end > len(data):
            break

        pkt_data = data[pkt_start:pkt_end]
        pkt_num += 1

        matches = scan_bytes_for_magic(pkt_data, f"packet #{pkt_num}")
        for m in matches:
            m.offset += pkt_start  # Adjust to file offset
        all_matches.extend(matches)

        offset = pkt_end

    print(f"  Analyzed {pkt_num} packets")
    return all_matches


# ──────────────────────────────────────────────
# Demo mode: generate a synthetic activation packet
# ──────────────────────────────────────────────

def generate_demo_packet() -> bytes:
    """
    Construct a synthetic BPFDoor-style activation packet for demonstration.

    Structure (simplified from Trend Micro analysis):
      [2 bytes: magic value]
      [variable: command string]
      [4 bytes: attacker IP (network byte order)]
      [2 bytes: attacker port]

    This is NOT a real exploit — it's a benign byte sequence for testing the scanner.
    """
    magic = struct.pack(">H", TCP_MAGIC)  # 0x5293
    command = b"justrobot"
    padding = b"\x00" * 4
    # Fake attacker IP: 127.0.0.1 (localhost — obviously not real)
    fake_ip = struct.pack("!I", 0x7f000001)
    fake_port = struct.pack(">H", 4444)

    packet = magic + padding + command + b"\x00" + fake_ip + fake_port

    return packet


def demo_2025_variant_auth():
    """
    Demonstrate the 2025 variant's MD5-based authentication mechanism.

    Instead of plain-text commands, the 2025 variant:
    1. Takes a command string from the magic packet
    2. Appends the fixed key "I5*AYbs@LdaWbsO"
    3. Computes MD5 hash
    4. Compares with expected hash to authenticate the controller

    This makes signature-based detection harder since the command
    strings are no longer visible in plaintext.
    """
    print("\n── 2025 Variant Authentication Demo ──")
    print(f"  Fixed key: {VARIANT_2025_FIXED_KEY.decode()}")
    print()

    test_commands = [b"justforfun", b"justrobot", b"custom_cmd"]
    for cmd in test_commands:
        combined = cmd + VARIANT_2025_FIXED_KEY
        md5_hash = hashlib.md5(combined).hexdigest()
        print(f"  MD5({cmd.decode()} + fixed_key) = {md5_hash}")

    print()
    print("  → In the 2025 variant, the controller sends a command string")
    print("    and the backdoor computes MD5(received + fixed_key)")
    print("    to verify the controller's authenticity.")
    print("    This replaces plain-text matching, making network-level")
    print("    signature detection more difficult.")


# ──────────────────────────────────────────────
# Main
# ──────────────────────────────────────────────

def main() -> None:
    ap = argparse.ArgumentParser(
        description="Scan PCAP files or raw data for BPFDoor magic packet signatures"
    )
    ap.add_argument("--pcap", type=Path, help="PCAP file to analyze")
    ap.add_argument("--demo", action="store_true",
                    help="Generate and scan a synthetic activation packet")
    ap.add_argument("--raw", type=Path,
                    help="Raw binary file to scan (non-PCAP)")
    args = ap.parse_args()

    if not (args.pcap or args.demo or args.raw):
        ap.print_help()
        print("\nTip: use --demo to see a synthetic BPFDoor activation packet analysis")
        sys.exit(0)

    print("=" * 60)
    print("BPFDoor Magic Packet Scanner")
    print("=" * 60)
    print()

    matches: list[PacketMatch] = []

    if args.demo:
        print("[*] Generating synthetic BPFDoor activation packet...")
        demo_pkt = generate_demo_packet()
        print(f"  Packet ({len(demo_pkt)} bytes): {demo_pkt.hex()}")
        print(f"  ASCII: {''.join(chr(b) if 32 <= b < 127 else '.' for b in demo_pkt)}")
        print()

        print("[*] Scanning synthetic packet for BPFDoor signatures...")
        matches = scan_bytes_for_magic(demo_pkt, "demo_packet")

        demo_2025_variant_auth()

    elif args.pcap:
        if not args.pcap.exists():
            print(f"Error: file not found: {args.pcap}", file=sys.stderr)
            sys.exit(1)
        print(f"[*] Scanning PCAP: {args.pcap}")
        matches = scan_pcap_file(args.pcap)

    elif args.raw:
        if not args.raw.exists():
            print(f"Error: file not found: {args.raw}", file=sys.stderr)
            sys.exit(1)
        print(f"[*] Scanning raw file: {args.raw}")
        data = args.raw.read_bytes()
        matches = scan_bytes_for_magic(data, str(args.raw))

    # Report results
    print()
    print("=" * 60)
    print(f"RESULTS: {len(matches)} signature(s) found")
    print("=" * 60)

    if matches:
        for i, m in enumerate(matches, 1):
            print(f"\n  Match #{i}:")
            print(f"    Type:     {m.magic_type}")
            print(f"    Offset:   0x{m.offset:08X} ({m.offset})")
            print(f"    Context:  {m.context_hex}")
            print(f"    ASCII:    {m.context_ascii}")
            if m.command_found:
                print(f"    Command:  '{m.command_found}' ← known BPFDoor command string!")

        print()
        print("⚠ BPFDoor activation signatures detected!")
        print("  If this is live traffic, investigate the source IP immediately.")
    else:
        print("\n  No BPFDoor signatures found in the analyzed data.")


if __name__ == "__main__":
    main()
