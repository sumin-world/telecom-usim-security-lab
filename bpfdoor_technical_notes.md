# BPFDoor: Technical Deep-Dive

## What is BPF?

Berkeley Packet Filter (BPF) is a kernel-level mechanism for filtering network packets. Originally developed in 1992, it allows programs to attach filters to sockets that inspect packets before they reach userspace.

```
┌─────────────────────────────────────────────┐
│  Network Interface Card (NIC)                │
│         ↓                                    │
│  ┌─────────────────────────────────┐         │
│  │  Kernel Space                    │         │
│  │    ↓                            │         │
│  │  BPF Filter (runs here)         │ ← BPFDoor hooks in here
│  │    ↓ (only matching packets)    │         │
│  │  Network Stack (TCP/IP)         │         │
│  └─────────────────────────────────┘         │
│         ↓                                    │
│  ┌─────────────────────────────────┐         │
│  │  Userspace                       │         │
│  │  Applications, Firewall rules    │         │
│  └─────────────────────────────────┘         │
└─────────────────────────────────────────────┘
```

**cBPF vs eBPF:**
- **cBPF (classic BPF)**: Simple packet filter bytecode. Used by BPFDoor's original variants.
- **eBPF (extended BPF)**: Modern, Turing-complete VM in the kernel. The 2025 SKT variant may have used eBPF for more sophisticated filtering.

## BPFDoor Attack Flow

```
Attacker                                Target (compromised server)
   │                                           │
   │  1. Send magic packet                     │
   │     [0x5293 | "justrobot" | IP | port]    │
   │  ─────────────────────────────────────►    │
   │                                           │
   │         BPF filter in kernel detects      │
   │         magic bytes → activates backdoor  │
   │                                           │
   │  2. Reverse shell connects back           │
   │  ◄─────────────────────────────────────    │
   │                                           │
   │  3. Attacker has shell access             │
   │  ═════════════════════════════════════     │
```

**Why this bypasses firewalls:**
- No port is "open" — the BPF filter intercepts packets before the firewall processes them
- No new connections are initiated by the target (the reverse shell looks like outbound traffic)
- No listening socket exists, so `netstat`/`ss` shows nothing

## cBPF Filter Structure (from BPFDoor)

The BPF filter bytecode that detects magic packets:

```c
struct sock_filter bpf_code[] = {
    { 0x28, 0, 0, 0x0000000c },  // ldh [12]     — Load IP header offset
    { 0x15, 0, 27, 0x00000800 }, // jeq #0x800   — Is this IPv4?
    // ... (protocol checks) ...
    { 0x48, 0, 0, 0x0000000e },  // ldh [14+X]   — Load magic byte offset
    { 0x15, 0, 1, 0x00005293 },  // jeq #0x5293  — Is magic value present?
    { 0x6, 0, 0, 0x0000ffff },   // ret #65535   — Accept packet (pass to backdoor)
    { 0x6, 0, 0, 0x00000000 },   // ret #0       — Reject packet (ignore)
};
```

**Reading this filter:**
1. Load 2 bytes at offset 12 (Ethernet type field)
2. Check if it's IPv4 (0x0800)
3. Navigate to TCP payload area
4. Load 2 bytes at the magic value offset
5. Compare with 0x5293 — if match, accept the packet
6. Otherwise, drop it silently

## 2025 Variant Changes

| Feature | Original | 2025 Variant (SKT) |
|---------|----------|-------------------|
| BPF type | cBPF | Possibly eBPF |
| Self-copy | `/dev/shm/kdmtmpflush` | Removed |
| Process names | `udevd`, `mingetty` | `smartd`, `dbus-daemon`, `hald-addon` |
| PID file | `/var/run/haldrund.pid` | Multiple paths (`hald-smartd.pid`, etc.) |
| Auth method | Plain text (`justforfun`) | MD5(command + `I5*AYbs@LdaWbsO`) |

The MD5 authentication change is significant — it means network signatures that look for plaintext command strings will miss the 2025 variant entirely.

## Detection Strategies

### What Works
- **Kernel-level monitoring**: audit BPF program loading events (`bpf()` syscall)
- **Process integrity**: compare `/proc/<pid>/exe` with claimed cmdline
- **Memory forensics**: dump BPF bytecode from sockets and analyze filter rules
- **Network traffic analysis**: look for unusual byte patterns in payload (magic values)

### What Doesn't Work
- Port scanning (no open ports)
- Connection-based IDS/IPS (no connections to track)
- File-based AV (2025 variant removed self-copy to disk)
- Standard log analysis (no connection logs generated)

## Relevance to SKT Breach

The BPFDoor backdoor was deployed on SKT's HSS (Home Subscriber Server), which stores authentication data for all ~25M subscribers. The attacker used BPFDoor to:

1. Maintain persistent access to HSS without detection
2. Exfiltrate IMSI, Ki, and other subscriber authentication data
3. Evade SKT's existing security monitoring (FDS, firewall, IDS)

The combination of kernel-level stealth and targeting of the single most critical database in the telecom infrastructure made this attack exceptionally damaging.
