#!/usr/bin/env bash
# ──────────────────────────────────────────────
# BPF Filter & Socket Enumeration Script
# 
# Enumerates loaded BPF programs, socket filters, and raw packet
# sockets on a Linux system. Useful for detecting kernel-level
# backdoors like BPFDoor that use BPF filters to intercept traffic.
#
# Usage: sudo bash detect_bpf_filters.sh
#
# Checks performed:
#   1. eBPF programs loaded in kernel (via bpftool)
#   2. BPF JIT compilation status
#   3. Raw packet sockets (/proc/net/packet)
#   4. Socket filter attachments per process
#   5. Suspicious process-to-socket correlations
#
# DISCLAIMER: Defensive tool only. Run on your own systems.
# ──────────────────────────────────────────────

set -euo pipefail

RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  BPF Filter & Socket Enumeration"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

# ──────────────────────────────────────────────
# 1. eBPF Programs (via bpftool)
# ──────────────────────────────────────────────
echo -e "${BLUE}[1/5] eBPF Programs${NC}"

if command -v bpftool &>/dev/null; then
    prog_count=$(bpftool prog show 2>/dev/null | grep -c "^[0-9]" || echo "0")
    echo "  Loaded eBPF programs: ${prog_count}"
    
    if [ "$prog_count" -gt 0 ]; then
        echo ""
        bpftool prog show 2>/dev/null | while IFS= read -r line; do
            echo "    $line"
        done
        echo ""
        
        # Flag socket_filter type programs (BPFDoor uses these)
        socket_filters=$(bpftool prog show 2>/dev/null | grep -i "socket_filter" || true)
        if [ -n "$socket_filters" ]; then
            echo -e "  ${YELLOW}⚠ Socket filter BPF programs found:${NC}"
            echo "$socket_filters" | while IFS= read -r line; do
                echo "    $line"
            done
            echo "  → Verify these are from legitimate software (tcpdump, wireshark, etc.)"
        fi
    fi
    
    echo ""
    echo "  eBPF maps loaded:"
    bpftool map show 2>/dev/null | head -20 | while IFS= read -r line; do
        echo "    $line"
    done || echo "    (none or not accessible)"
else
    echo -e "  ${YELLOW}bpftool not installed${NC}"
    echo "  Install: apt install linux-tools-common linux-tools-\$(uname -r)"
    echo "  Without bpftool, eBPF program enumeration is limited."
fi
echo ""

# ──────────────────────────────────────────────
# 2. BPF JIT Status
# ──────────────────────────────────────────────
echo -e "${BLUE}[2/5] BPF JIT Configuration${NC}"

jit_enable="/proc/sys/net/core/bpf_jit_enable"
jit_harden="/proc/sys/net/core/bpf_jit_harden"

if [ -f "$jit_enable" ]; then
    val=$(cat "$jit_enable" 2>/dev/null || echo "?")
    echo "  bpf_jit_enable = $val"
    case "$val" in
        0) echo "    → JIT disabled (BPF programs interpreted, slower but simpler to audit)" ;;
        1) echo "    → JIT enabled (normal for modern kernels)" ;;
        2) echo "    → JIT always-on (forced for all BPF programs)" ;;
    esac
fi

if [ -f "$jit_harden" ]; then
    val=$(cat "$jit_harden" 2>/dev/null || echo "?")
    echo "  bpf_jit_harden = $val"
    case "$val" in
        0) echo -e "    → ${YELLOW}Not hardened — constant blinding disabled${NC}" ;;
        1) echo "    → Hardened for unprivileged users" ;;
        2) echo -e "    → ${GREEN}Fully hardened — constant blinding for all users${NC}" ;;
    esac
fi
echo ""

# ──────────────────────────────────────────────
# 3. Raw Packet Sockets
# ──────────────────────────────────────────────
echo -e "${BLUE}[3/5] Raw Packet Sockets (/proc/net/packet)${NC}"

if [ -f /proc/net/packet ]; then
    # Count data lines (excluding header)
    pkt_count=$(tail -n +2 /proc/net/packet 2>/dev/null | wc -l)
    
    if [ "$pkt_count" -gt 0 ]; then
        echo -e "  ${YELLOW}Found $pkt_count raw packet socket(s)${NC}"
        echo ""
        echo "  Raw data:"
        cat /proc/net/packet 2>/dev/null | while IFS= read -r line; do
            echo "    $line"
        done
        echo ""
        echo "  Note: Raw packet sockets are used by tcpdump, Wireshark, etc."
        echo "  BPFDoor also uses them to intercept magic packets at kernel level."
        echo "  → Cross-reference with process list below to identify owners."
    else
        echo -e "  ${GREEN}No raw packet sockets found${NC}"
    fi
else
    echo "  /proc/net/packet not available (not Linux or restricted)"
fi
echo ""

# ──────────────────────────────────────────────
# 4. Processes with Packet Capture Capabilities
# ──────────────────────────────────────────────
echo -e "${BLUE}[4/5] Processes with Network Capture Activity${NC}"

# Look for processes that have AF_PACKET sockets
echo "  Processes with AF_PACKET (raw) sockets:"
found_any=false

for pid_dir in /proc/[0-9]*; do
    pid=$(basename "$pid_dir")
    
    # Check if process has packet-type sockets
    if [ -d "$pid_dir/fd" ]; then
        for fd in "$pid_dir/fd"/*; do
            target=$(readlink "$fd" 2>/dev/null || true)
            if [[ "$target" == *"socket:"* ]]; then
                inode=$(echo "$target" | grep -o '[0-9]*')
                
                # Check if this inode appears in /proc/net/packet
                if grep -q "$inode" /proc/net/packet 2>/dev/null; then
                    cmdline=$(tr '\0' ' ' < "$pid_dir/cmdline" 2>/dev/null || echo "[unreadable]")
                    cmdline="${cmdline:0:80}"
                    
                    echo -e "    ${YELLOW}PID $pid${NC}: $cmdline"
                    echo "      Socket inode: $inode"
                    found_any=true
                fi
            fi
        done 2>/dev/null
    fi
done

if [ "$found_any" = false ]; then
    echo -e "    ${GREEN}None found${NC}"
fi
echo ""

# ──────────────────────────────────────────────
# 5. BPFDoor-Specific Process Name Check
# ──────────────────────────────────────────────
echo -e "${BLUE}[5/5] BPFDoor Process Name Masquerade Check${NC}"

# Known BPFDoor masquerade basenames
SUSPICIOUS_NAMES=(
    "hpasmmld" "hpasmlited" "smartadm"
    "hald-addon-volume" "hald-addon-acpi"
    "haldrund" "hald-smartd"
)

found_suspicious=false
for name in "${SUSPICIOUS_NAMES[@]}"; do
    pids=$(pgrep -f "$name" 2>/dev/null || true)
    if [ -n "$pids" ]; then
        for pid in $pids; do
            cmdline=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || echo "?")
            exe=$(readlink "/proc/$pid/exe" 2>/dev/null || echo "?")
            ppid=$(grep -m1 PPid "/proc/$pid/status" 2>/dev/null | awk '{print $2}' || echo "?")
            
            echo -e "  ${RED}🔴 ALERT: Process matching '$name'${NC}"
            echo "    PID:     $pid"
            echo "    cmdline: ${cmdline:0:100}"
            echo "    exe:     $exe"
            echo "    PPID:    $ppid"
            
            # Extra check: does the exe match what cmdline claims?
            claimed=$(echo "$cmdline" | awk '{print $1}')
            if [ "$exe" != "$claimed" ] && [ "$exe" != "?" ]; then
                echo -e "    ${RED}⚠ MISMATCH: exe='$exe' but cmdline claims '$claimed'${NC}"
                echo "    → This is a strong indicator of process name masquerading!"
            fi
            
            found_suspicious=true
        done
    fi
done

if [ "$found_suspicious" = false ]; then
    echo -e "  ${GREEN}No known BPFDoor masquerade names in process list${NC}"
fi

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Scan Complete"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
