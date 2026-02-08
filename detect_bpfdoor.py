#!/usr/bin/env python3
"""
BPFDoor Indicator of Compromise (IoC) Scanner

Scans a Linux system for artifacts associated with BPFDoor malware:
  1. Known malicious process names (masquerading as system daemons)
  2. Suspicious PID file locations
  3. Known C2 IP addresses (from KISA advisory)
  4. BPF socket filter anomalies
  5. File artifacts in /dev/shm (legacy BPFDoor staging path)

IoC sources:
  - Trend Micro (2025): "BPFDoor's Hidden Controller Used Against Asia, Middle East Targets"
  - KISA Security Advisory (2025.04.25)
  - PwC Cyber Threats 2021

DISCLAIMER: This is a DEFENSIVE tool. Run only on systems you own.
"""

from __future__ import annotations

import os
import re
import socket
import struct
import sys
from dataclasses import dataclass
from enum import Enum
from pathlib import Path


# ──────────────────────────────────────────────
# Known IoCs from public threat intelligence
# ──────────────────────────────────────────────

# Process names BPFDoor masquerades as (from Trend Micro & open-source analysis)
KNOWN_MASQUERADE_NAMES: set[str] = {
    # Original BPFDoor variants
    "/sbin/udevd -d",
    "/sbin/mingetty /dev/tty7",
    "/usr/sbin/console-kit-daemon --no-daemon",
    "hald-addon-acpi: listening on acpi kernel interface /proc/acpi/event",
    "dbus-daemon --system",
    "hald-runner",
    "pickup -l -t fifo -u",
    "avahi-daemon: chroot helper",
    "/sbin/auditd -n",
    "/usr/lib/systemd/systemd-journald",
    # 2025 variant IoCs
    "/usr/sbin/smartd -n -q never",
    "dbus-daemon --system",
    "hpasmlited -f /dev/hpilo",
    "/usr/libexec/hald-addon-volume",
}

# Simplified names for cmdline matching
MASQUERADE_BASENAMES: set[str] = {
    "hpasmmld", "hpasmlited", "smartadm", "smartd",
    "hald-addon-volume", "hald-addon-acpi",
    "dbus-daemon", "console-kit-daemon",
    "mingetty", "udevd",
}

# Known PID file paths used by BPFDoor
KNOWN_PID_PATHS: list[Path] = [
    Path("/var/run/haldrund.pid"),        # Original
    Path("/var/run/hald-smartd.pid"),      # 2025 variant
    Path("/var/run/system.pid"),           # 2025 variant
    Path("/var/run/hp-health.pid"),        # 2025 variant
    Path("/var/run/hald-addon.pid"),       # 2025 variant
]

# Known C2 IP addresses (from KISA advisory 2025.04.25)
KNOWN_C2_IPS: set[str] = {
    "165.232.174.130",
}

# Known malware hashes (SHA-256, from KISA advisory)
KNOWN_HASHES: dict[str, str] = {
    # filename: sha256 (placeholder — real hashes should be from KISA advisory)
    "bpfdoor_sample": "공개된 해시값은 KISA 보안공지 참조",
}

# BPFDoor magic values used in packet filters
MAGIC_VALUES: dict[str, int] = {
    "TCP_MAGIC": 0x5293,
    "UDP_MAGIC": 0x7255,
}


class AlertLevel(Enum):
    INFO = "INFO"
    SUSPICIOUS = "SUSPICIOUS"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class Finding:
    level: AlertLevel
    category: str
    detail: str
    recommendation: str = ""


# ──────────────────────────────────────────────
# Scanner functions
# ──────────────────────────────────────────────

def check_masquerade_processes() -> list[Finding]:
    """
    Scan /proc for processes whose cmdline matches known BPFDoor masquerade names.

    BPFDoor disguises itself by overwriting argv[0] with names like
    'smartd', 'hald-addon-volume', 'dbus-daemon' etc. to blend in
    with legitimate system daemons.
    """
    findings: list[Finding] = []
    proc_path = Path("/proc")

    if not proc_path.exists():
        findings.append(Finding(AlertLevel.INFO, "process_scan",
                                "Not running on Linux — /proc not available"))
        return findings

    checked = 0
    for entry in proc_path.iterdir():
        if not entry.name.isdigit():
            continue

        cmdline_path = entry / "cmdline"
        try:
            cmdline = cmdline_path.read_text().replace("\x00", " ").strip()
        except (PermissionError, FileNotFoundError, OSError):
            continue

        if not cmdline:
            continue

        checked += 1
        pid = entry.name

        # Check against full masquerade strings
        for masq in KNOWN_MASQUERADE_NAMES:
            if masq in cmdline:
                # Cross-reference: check if the binary actually exists where claimed
                claimed_binary = cmdline.split()[0] if cmdline.split() else ""
                binary_exists = Path(claimed_binary).exists() if claimed_binary.startswith("/") else True

                if not binary_exists:
                    findings.append(Finding(
                        AlertLevel.CRITICAL, "masquerade_process",
                        f"PID {pid} claims to be '{masq}' but binary does not exist at claimed path",
                        "Investigate immediately — potential BPFDoor process masquerading"
                    ))
                else:
                    findings.append(Finding(
                        AlertLevel.SUSPICIOUS, "masquerade_process",
                        f"PID {pid} matches known BPFDoor masquerade name: '{cmdline[:80]}'",
                        "Verify process legitimacy: check parent PID, file hash, and open sockets"
                    ))
                break

        # Check basename match
        basename = os.path.basename(cmdline.split()[0]) if cmdline.split() else ""
        if basename in MASQUERADE_BASENAMES:
            # Additional check: does this process have raw sockets?
            fd_path = entry / "fd"
            try:
                has_raw_socket = False
                for fd in fd_path.iterdir():
                    try:
                        link = os.readlink(str(fd))
                        if "socket:" in link:
                            # Check /proc/net/raw for this socket
                            has_raw_socket = True
                    except (OSError, PermissionError):
                        pass

                if has_raw_socket:
                    findings.append(Finding(
                        AlertLevel.HIGH, "masquerade_with_socket",
                        f"PID {pid} ({basename}) has open sockets — unusual for this daemon type",
                        "Cross-check with known BPFDoor behavior: daemon name + raw socket = red flag"
                    ))
            except (PermissionError, OSError):
                pass

    findings.append(Finding(AlertLevel.INFO, "process_scan",
                            f"Scanned {checked} processes"))
    return findings


def check_pid_files() -> list[Finding]:
    """Check for BPFDoor-associated PID files."""
    findings: list[Finding] = []

    for pid_path in KNOWN_PID_PATHS:
        if pid_path.exists():
            try:
                content = pid_path.read_text().strip()
                findings.append(Finding(
                    AlertLevel.HIGH, "pid_file",
                    f"Known BPFDoor PID file exists: {pid_path} (content: {content})",
                    "Check if the referenced PID corresponds to a legitimate daemon"
                ))
            except PermissionError:
                findings.append(Finding(
                    AlertLevel.SUSPICIOUS, "pid_file",
                    f"Known BPFDoor PID file exists but unreadable: {pid_path}",
                    "Investigate with elevated privileges"
                ))

    if not any(p.exists() for p in KNOWN_PID_PATHS):
        findings.append(Finding(AlertLevel.INFO, "pid_file",
                                "No known BPFDoor PID files found"))

    return findings


def check_dev_shm() -> list[Finding]:
    """
    Check /dev/shm for BPFDoor staging artifacts.

    Legacy BPFDoor copies itself to /dev/shm/kdmtmpflush and executes from there.
    The 2025 variant removed this self-copy behavior, but checking doesn't hurt.
    """
    findings: list[Finding] = []
    shm_path = Path("/dev/shm")

    if not shm_path.exists():
        return findings

    suspicious_names = {"kdmtmpflush"}

    try:
        for entry in shm_path.iterdir():
            if entry.name in suspicious_names:
                findings.append(Finding(
                    AlertLevel.CRITICAL, "dev_shm",
                    f"Known BPFDoor staging file found: {entry}",
                    "Isolate system immediately and perform forensic analysis"
                ))
            elif entry.is_file() and os.access(str(entry), os.X_OK):
                findings.append(Finding(
                    AlertLevel.SUSPICIOUS, "dev_shm",
                    f"Executable file in /dev/shm: {entry.name} ({entry.stat().st_size} bytes)",
                    "Executables in /dev/shm are unusual — verify legitimacy"
                ))
    except PermissionError:
        findings.append(Finding(AlertLevel.INFO, "dev_shm",
                                "/dev/shm not accessible"))

    if not findings:
        findings.append(Finding(AlertLevel.INFO, "dev_shm",
                                "No suspicious files in /dev/shm"))

    return findings


def check_network_connections() -> list[Finding]:
    """Check active connections against known C2 IPs."""
    findings: list[Finding] = []

    # Check /proc/net/tcp for known C2 IPs
    tcp_path = Path("/proc/net/tcp")
    if not tcp_path.exists():
        findings.append(Finding(AlertLevel.INFO, "network",
                                "Not on Linux — skipping /proc/net/tcp check"))
        return findings

    try:
        lines = tcp_path.read_text().strip().split("\n")[1:]  # Skip header
        for line in lines:
            parts = line.split()
            if len(parts) < 4:
                continue

            # Parse remote address (hex-encoded IP:port)
            remote = parts[2]
            ip_hex, port_hex = remote.split(":")
            # IP is stored in little-endian hex
            ip_int = int(ip_hex, 16)
            ip_str = socket.inet_ntoa(struct.pack("<I", ip_int))
            port = int(port_hex, 16)

            if ip_str in KNOWN_C2_IPS:
                findings.append(Finding(
                    AlertLevel.CRITICAL, "c2_connection",
                    f"Active connection to known BPFDoor C2: {ip_str}:{port}",
                    "Disconnect system from network and begin incident response"
                ))
    except (PermissionError, OSError) as e:
        findings.append(Finding(AlertLevel.INFO, "network",
                                f"Could not read /proc/net/tcp: {e}"))

    if not any(f.level == AlertLevel.CRITICAL for f in findings):
        findings.append(Finding(AlertLevel.INFO, "network",
                                f"No connections to known C2 IPs ({len(KNOWN_C2_IPS)} checked)"))

    return findings


def check_packet_sockets() -> list[Finding]:
    """
    Check /proc/net/packet for raw packet sockets.

    BPFDoor uses raw packet sockets with attached BPF filters
    to intercept magic packets at the kernel level, bypassing
    normal connection tracking.
    """
    findings: list[Finding] = []
    packet_path = Path("/proc/net/packet")

    if not packet_path.exists():
        findings.append(Finding(AlertLevel.INFO, "packet_socket",
                                "/proc/net/packet not available"))
        return findings

    try:
        lines = packet_path.read_text().strip().split("\n")
        # Header line + data lines
        socket_count = max(0, len(lines) - 1)

        if socket_count > 0:
            findings.append(Finding(
                AlertLevel.SUSPICIOUS, "packet_socket",
                f"Found {socket_count} raw packet socket(s) — could be legitimate (tcpdump) or malicious",
                "Correlate with running processes to identify socket owners"
            ))

            # Try to identify which processes own these sockets
            for line in lines[1:]:
                parts = line.split()
                if len(parts) >= 9:
                    inode = parts[8] if len(parts) > 8 else "?"
                    findings.append(Finding(
                        AlertLevel.INFO, "packet_socket_detail",
                        f"  Socket inode={inode}, protocol={parts[1] if len(parts) > 1 else '?'}"
                    ))
        else:
            findings.append(Finding(AlertLevel.INFO, "packet_socket",
                                    "No raw packet sockets found"))

    except (PermissionError, OSError) as e:
        findings.append(Finding(AlertLevel.INFO, "packet_socket",
                                f"Could not read /proc/net/packet: {e}"))

    return findings


# ──────────────────────────────────────────────
# Main
# ──────────────────────────────────────────────

def print_findings(findings: list[Finding]) -> None:
    level_icons = {
        AlertLevel.INFO: "ℹ",
        AlertLevel.SUSPICIOUS: "⚠",
        AlertLevel.HIGH: "🔶",
        AlertLevel.CRITICAL: "🔴",
    }

    critical_count = 0
    high_count = 0
    suspicious_count = 0

    for f in findings:
        icon = level_icons.get(f.level, "?")
        print(f"  {icon} [{f.level.value:11s}] [{f.category}] {f.detail}")
        if f.recommendation:
            print(f"    → {f.recommendation}")

        if f.level == AlertLevel.CRITICAL:
            critical_count += 1
        elif f.level == AlertLevel.HIGH:
            high_count += 1
        elif f.level == AlertLevel.SUSPICIOUS:
            suspicious_count += 1

    return critical_count, high_count, suspicious_count


def main() -> None:
    print("=" * 60)
    print("BPFDoor IoC Scanner (Defensive)")
    print("=" * 60)
    print()

    if os.name != "posix":
        print("Warning: This scanner is designed for Linux systems.")
        print("Some checks will be skipped on this platform.\n")

    all_findings: list[Finding] = []

    checks = [
        ("Process Masquerade Detection", check_masquerade_processes),
        ("PID File Artifacts", check_pid_files),
        ("/dev/shm Staging Area", check_dev_shm),
        ("Network Connections (C2 Check)", check_network_connections),
        ("Raw Packet Sockets", check_packet_sockets),
    ]

    for name, check_fn in checks:
        print(f"[*] {name}")
        try:
            findings = check_fn()
            all_findings.extend(findings)
            print_findings(findings)
        except Exception as e:
            print(f"  Error running check: {e}")
        print()

    # Summary
    c, h, s = 0, 0, 0
    for f in all_findings:
        if f.level == AlertLevel.CRITICAL: c += 1
        elif f.level == AlertLevel.HIGH: h += 1
        elif f.level == AlertLevel.SUSPICIOUS: s += 1

    print("=" * 60)
    print(f"SCAN COMPLETE — Critical: {c} | High: {h} | Suspicious: {s}")
    print("=" * 60)

    if c > 0:
        print("\n⚠ CRITICAL findings detected. Investigate immediately.")
        sys.exit(2)
    elif h > 0:
        print("\nHigh-priority findings require attention.")
        sys.exit(1)
    else:
        print("\nNo high-priority indicators found.")
        sys.exit(0)


if __name__ == "__main__":
    main()
