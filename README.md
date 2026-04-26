<p align="center">
  <img src="assets/banner.png" alt="NetSieve Banner" width="700"/>
</p>

<p align="center">
  <strong>Real-Time Network Intrusion Detection System & Cryptographic Forensic Logger</strong><br/>
  <em>Zero-dependency bare-metal C • Double-buffered TUI • SHA-256 chained evidence ledger</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/language-C-blue?style=flat-square" alt="C"/>
  <img src="https://img.shields.io/badge/dependencies-zero-brightgreen?style=flat-square" alt="Zero deps"/>
  <img src="https://img.shields.io/badge/license-MIT-yellow?style=flat-square" alt="MIT"/>
  <img src="https://img.shields.io/badge/platform-Linux-lightgrey?style=flat-square" alt="Linux"/>
</p>

---

## What Is NetSieve?

NetSieve is a **passive network intrusion detection system (IDS)** that sniffs raw Ethernet frames directly from your NIC, checks every packet's source and destination IP against a blacklist of known threats, and logs flagged traffic into a **tamper-proof cryptographic chain** — think of it as a mini-blockchain for forensic evidence.

Everything — the data structures, the SHA-256 implementation, the TUI renderer — is written from scratch in pure C with **zero external libraries**.

### What It Does

| Capability | How |
|---|---|
| **Sniff raw traffic** | `AF_PACKET` raw socket in promiscuous mode |
| **Detect threats** | Binary Search Tree lookup against IP blacklist |
| **Log evidence** | SHA-256-chained append-only forensic ledger |
| **Visualize live** | Double-buffered TUI with sparklines, meters, hex dumps |
| **Persist data** | Binary serialization of the full chain to `ledger.dat` |

### What It Does NOT Do

NetSieve is a **detection** tool, not a **prevention** tool. It watches and records — it does not drop or block packets at the firewall level. Think of it as a security camera, not a locked door.

---

## Architecture

```
                    ┌────────────────────────────────────┐
                    │           NETWORK INTERFACE         │
                    │         (eth0 / wlan0 / lo)         │
                    └──────────────┬─────────────────────┘
                                   │ AF_PACKET raw socket
                                   ▼
                    ┌──────────────────────────────────┐
                    │       CAPTURE THREAD              │
                    │  recvfrom() → pool_acquire() →    │
                    │  copy frame → queue_enqueue()     │
                    └──────────────┬───────────────────┘
                                   │
              ┌────────────────────┼────────────────────┐
              │                    │                     │
              ▼                    ▼                     ▼
    ┌─────────────────┐  ┌─────────────────┐  ┌──────────────────┐
    │  OBJECT POOL     │  │ INGESTION QUEUE │  │  ANALYSIS THREAD  │
    │  4096 pre-alloc  │  │  FIFO + condvar │  │  dequeue →        │
    │  nodes, LIFO     │  │  blocking wait  │  │  dissect →        │
    │  free list       │  │                 │  │  BST lookup →     │
    │                  │  │                 │  │  ledger commit →  │
    │  ZERO malloc()   │  │                 │  │  pool release     │
    │  during capture  │  │                 │  │                   │
    └─────────────────┘  └─────────────────┘  └────────┬──────────┘
                                                        │
                         ┌──────────────────────────────┤
                         │                              │
                         ▼                              ▼
              ┌───────────────────┐         ┌───────────────────────┐
              │  BST THREAT SIEVE │         │  FORENSIC LEDGER      │
              │  8192 IPs, arena  │         │  SHA-256 chained      │
              │  rwlock for       │         │  blocks, binary I/O   │
              │  concurrent reads │         │  → ledger.dat         │
              └───────────────────┘         └───────────────────────┘
                                                        │
                                                        ▼
              ┌──────────────────────────────────────────────────────┐
              │                    TUI ENGINE                        │
              │  Double-buffered cell grid • Diff-based ANSI flush  │
              │  ╭── Dashboard ──────╮╭── Threat Feed ──────╮       │
              │  │ RX ▂▃▅▆▇█▇▅▃▂    ││ ▪ 8.8.8.8 → DROP   │       │
              │  │ Pool [████░░] 62% ││ ▪ 1.1.1.1 → DROP   │       │
              │  ╰───────────────────╯╰─────────────────────╯       │
              │  ╭── Ledger Explorer ───────────────────────╮       │
              │  │ BLK #3  SHA-256: a4f3c9e8...            │       │
              │  │ 00000000  48 65 6c 6c 6f  Hello         │       │
              │  ╰──────────────────────────────────────────╯       │
              │  ◆ NetSieve │ eth0 │ Up: 00:05:23 │ Pkts: 14209    │
              └──────────────────────────────────────────────────────┘
```

---

## Quick Start

### Prerequisites

- **Linux** (any distro — kernel 3.x+)
- **GCC** with C11 support
- **Root access** (required for raw sockets)

### Build

```bash
git clone <repo-url> netsieve
cd netsieve
make
```

That's it. No `./configure`, no `cmake`, no package installs. Zero dependencies.

### Run

```bash
# Basic: monitor loopback with the included blacklist
sudo ./netsieve lo blacklist.txt

# Monitor your real interface
sudo ./netsieve eth0 blacklist.txt

# WiFi
sudo ./netsieve wlan0 blacklist.txt
```

Press **`q`** to quit gracefully. The forensic ledger is saved to `ledger.dat` on exit.

---

## Demo: Watching It Detect Threats

This walkthrough lets you see NetSieve flag malicious IPs in real time on your own machine. No external network needed.

### Step 1 — Build

```bash
cd /path/to/netsieve
make
```

### Step 2 — Review the blacklist

The included `blacklist.txt` contains these IPs for testing:

```
127.0.0.1           # Loopback — triggers on ANY localhost traffic
45.33.32.156         # scanme.nmap.org
8.8.8.8              # Google DNS
1.1.1.1              # Cloudflare DNS
185.220.101.34       # Known Tor exit node
```

### Step 3 — Start NetSieve on loopback

Open **Terminal 1**:

```bash
sudo ./netsieve lo blacklist.txt
```

You'll see the TUI launch with:
- **Dashboard** showing packet counters at 0
- **Threat Feed** saying "No threats detected"
- **Ledger Explorer** showing the genesis block (BLK #0)

### Step 4 — Generate traffic to trigger detections

Open **Terminal 2** and run any of these:

```bash
# METHOD 1: Ping loopback (triggers instantly because 127.0.0.1 is blacklisted)
ping -c 5 127.0.0.1

# METHOD 2: Ping Google DNS (triggers because 8.8.8.8 is blacklisted)
ping -c 5 8.8.8.8

# METHOD 3: Curl a website (DNS lookup may hit 8.8.8.8 or 1.1.1.1)
curl -s http://example.com > /dev/null

# METHOD 4: Ping the Nmap scanner
ping -c 3 45.33.32.156
```

### Step 5 — Watch the TUI light up

Switch back to **Terminal 1**. You should see:

1. **Dashboard** — packet counter climbing, sparkline showing throughput
2. **Threat Feed** — red-highlighted entries appearing:
   ```
   ▪ 127.0.0.1:0 → DROP [ICMP]
   ▪ 8.8.8.8:0   → DROP [ICMP]
   ```
3. **Ledger Explorer** — block number incrementing, SHA-256 hashes updating, hex dump of the captured payload
4. **Status Bar** — packet count and uptime ticking

### Step 6 — Quit and inspect the output

Press **`q`**. NetSieve prints a session summary:

```
── NetSieve Session Summary ─────────────────────
  Interface:        lo
  Uptime:           00:01:23
  Packets captured: 847
  Packets dropped:  0
  Packets analyzed: 847
  Threats detected: 10
  Ledger blocks:    11
  Total traffic:    0.14 MB
─────────────────────────────────────────────────
```

The forensic ledger is now saved as `ledger.dat` in the project directory. Next time you start NetSieve, it resumes from where it left off.

---

## How the Forensic Ledger Works

This is the core forensic feature. The ledger is a **singly linked list where each node (block) contains a SHA-256 hash of the previous node**. This makes it tamper-proof — changing any byte in any block breaks every hash that follows.

### The Chain, Step by Step

**At startup**, NetSieve creates a **genesis block** — the anchor of the chain:

```
  ╔═══════════════════════════════════════════════════════════╗
  ║  GENESIS BLOCK (BLK #0)                                  ║
  ╠═══════════════════════════════════════════════════════════╣
  ║                                                           ║
  ║  prev_hash:  0000000000000000000000000000000000000000...  ║
  ║              (all zeros — there is no previous block)     ║
  ║                                                           ║
  ║  index:      0                                            ║
  ║  timestamp:  2026-04-26 18:30:00                          ║
  ║  payload:    (empty — genesis has no packet data)         ║
  ║                                                           ║
  ║  self_hash:  SHA-256( prev_hash + index + timestamp       ║
  ║                       + meta + payload )                  ║
  ║           =  e3b0c442...98f0b04e                          ║
  ║                                                           ║
  ╚═══════════════════════════════════════════════════════════╝
```

**When the first threat is detected** (e.g., a packet from `8.8.8.8`), a new block is forged:

```
  GENESIS (BLK #0)                    BLOCK #1
  ┌──────────────────┐          ┌──────────────────────────┐
  │                  │          │                          │
  │  prev: 000000... │────┐     │  prev: e3b0c442...       │◄── this IS
  │  data: (empty)   │    │     │        (hash of genesis)  │    genesis's
  │  hash: e3b0c442..│    └────►│                          │    self_hash
  │                  │          │  index: 1                 │
  └──────────────────┘          │  timestamp: 18:30:05      │
                                │  meta: {                  │
                                │    src: 8.8.8.8           │
                                │    dst: 192.168.1.100     │
                                │    proto: ICMP             │
                                │  }                        │
                                │  payload: [raw bytes...]  │
                                │                          │
                                │  self_hash: SHA-256(      │
                                │    prev + idx + ts +      │
                                │    meta + payload )       │
                                │  = a4f3c9e8...           │
                                └──────────────────────────┘
```

**Second threat arrives** (e.g., `127.0.0.1`):

```
  BLK #0               BLK #1                  BLK #2
  ┌────────────┐   ┌─────────────────┐   ┌─────────────────────┐
  │prev: 000...│   │prev: e3b0c4...  │   │prev: a4f3c9...      │
  │hash: e3b0..│──►│hash: a4f3c9...  │──►│                     │
  └────────────┘   └─────────────────┘   │idx:  2              │
                                          │src:  127.0.0.1      │
                                          │dst:  127.0.0.1      │
                                          │data: [ICMP echo...] │
                                          │                     │
                                          │hash: 7b2e19...      │
                                          └─────────────────────┘
```

### Why This Makes It Tamper-Proof

Each block's `self_hash` is computed over **all of its data INCLUDING the previous block's hash**:

```
self_hash = SHA-256( prev_hash | index | timestamp | metadata | payload_len | payload )
```

If an attacker tries to modify Block #1's payload (to hide evidence), the `self_hash` of Block #1 changes. But Block #2's `prev_hash` still stores the **original** hash of Block #1. Now they don't match — the chain is broken. To fix that, the attacker would need to recompute Block #2's hash, but then Block #3 breaks, and so on. **You'd have to rewrite the entire chain**, which is detectable by `ns_ledger_verify()`.

```
  TAMPERED                                    DETECTED!
  ┌─────────────┐   ┌─────────────┐   ┌─────────────────┐
  │BLK #0       │   │BLK #1       │   │BLK #2           │
  │hash: e3b0c4.│──►│hash: ????   │ ✗ │prev: a4f3c9...  │
  └─────────────┘   │  (changed!) │   │  (expects old    │
                     └─────────────┘   │   BLK#1 hash!)  │
                                       └─────────────────┘
                                         ▲
                                         │
                                    MISMATCH = TAMPERING
```

At shutdown, NetSieve runs `ns_ledger_verify()` — it walks the entire chain, recomputes every hash, and confirms the links are unbroken:

```
✓ Ledger integrity verified: 11 blocks, chain valid
```

### What Gets Stored in Each Block

| Field | Size | Description |
|---|---|---|
| `prev_hash` | 32 bytes | SHA-256 of the previous block |
| `self_hash` | 32 bytes | SHA-256 of this block's contents |
| `index` | 8 bytes | Monotonic block number (0, 1, 2, ...) |
| `timestamp` | 16 bytes | Kernel-precision capture time |
| `meta.src_ip` | 4 bytes | Source IPv4 address |
| `meta.dst_ip` | 4 bytes | Destination IPv4 address |
| `meta.src_port` | 2 bytes | Source port |
| `meta.dst_port` | 2 bytes | Destination port |
| `meta.protocol` | 1 byte | IP protocol (6=TCP, 17=UDP, 1=ICMP) |
| `payload` | ≤512 bytes | Raw packet payload snapshot |

The entire chain is serialized to `ledger.dat` as a binary file on exit and reloaded on next startup.

---

## Project Structure

```
netsieve/
├── include/
│   └── netsieve.h          # Master header — all structs & prototypes (772 lines)
├── src/
│   ├── main.c              # Entry point, lifecycle orchestrator
│   ├── utils.c             # IP conversion, clocks, logging
│   ├── sha256.c            # Pure-C SHA-256 (FIPS 180-4)
│   ├── pool.c              # Object Pool (arena + free list) & Ingestion Queue
│   ├── stack.c             # Protocol Dissector Stack (inline pool)
│   ├── dissect.c           # Ethernet → IPv4 → TCP/UDP/ICMP parser
│   ├── bst.c               # BST Threat Sieve (arena-backed, rwlock)
│   ├── ledger.c            # Cryptographic forensic chain
│   ├── net.c               # AF_PACKET raw socket engine
│   ├── tui.c               # Double-buffered TUI renderer (1018 lines)
│   └── pipeline.c          # Analysis pipeline (consumer thread)
├── assets/
│   └── banner.png          # Project banner
├── blacklist.txt           # Sample IP blacklist for testing
├── Makefile                # Build system
└── README.md               # You are here
```

**Total: ~4,000 lines of pure C.** No external dependencies whatsoever.

---

## Data Structures

| Structure | Type | Purpose | Allocation |
|---|---|---|---|
| **Object Pool** | Contiguous arena + LIFO free list | Pre-allocated packet buffers | Single `calloc` at startup |
| **Ingestion Queue** | FIFO singly linked list | Thread-safe producer/consumer handoff | Nodes from Object Pool |
| **Dissector Stack** | LIFO stack | Protocol layer parsing (Eth→IP→TCP) | 8-node inline pool (zero heap) |
| **Threat Sieve** | Binary Search Tree | O(log n) IP blacklist lookups | 8192-node static arena |
| **Forensic Ledger** | Singly linked list | SHA-256-chained evidence blocks | `malloc` per block (rare path only) |

### Memory Safety

The hard constraint: **zero `malloc`/`free` calls during live packet capture**. The Object Pool pre-allocates 4096 nodes at startup. During capture, acquiring and releasing nodes is an O(1) pointer swap — no heap allocator ever touches the hot path.

---

## Blacklist Configuration

Edit `blacklist.txt` — one IPv4 address per line:

```bash
# Comments start with #
# Empty lines are ignored

# Known C2 servers
45.33.32.156
185.220.101.34

# Your own entries
10.0.0.50
192.168.1.200
```

### Sourcing Real Threat Intelligence

| Source | URL | Format |
|---|---|---|
| AbuseIPDB | https://abuseipdb.com | CSV export → extract IPs |
| AlienVault OTX | https://otx.alienvault.com | Pulse indicators |
| Emerging Threats | https://rules.emergingthreats.net | IP reputation lists |
| Feodo Tracker | https://feodotracker.abuse.ch | Botnet C2 IPs |
| Tor Exit Nodes | https://check.torproject.org/exit-addresses | Bulk list |

---

## Build Targets

```bash
make            # Build with -std=c11 -Wall -Wextra -pedantic -O2 -g
make clean      # Remove build artifacts and binary
make valgrind   # Run under Valgrind for memory leak checking
make run        # sudo ./netsieve lo (quick test on loopback)
```

---

## Controls

| Key | Action |
|---|---|
| `q` / `Q` | Quit gracefully (saves ledger, prints summary) |
| `Ctrl+C` | Quit gracefully (same as `q`) |

The terminal auto-resizes on window change (`SIGWINCH`).

---

## Technical Specifications

- **Language**: C11 (POSIX.1-2008)
- **Compiler flags**: `-std=c11 -Wall -Wextra -pedantic -O2 -g -pthread`
- **Dependencies**: Zero. Only POSIX system headers.
- **Socket**: `AF_PACKET` / `SOCK_RAW` with `ETH_P_ALL`
- **Threads**: 3 (main/TUI + capture + analysis)
- **TUI**: Raw `termios` mode, non-blocking input, ANSI 256-color
- **Rendering**: Double-buffered cell grid, diff-based flush (zero flicker)
- **Crypto**: FIPS 180-4 SHA-256, pure C implementation
- **Binary size**: ~155 KB (with debug symbols)

---

## License

MIT

---

<p align="center">
  <strong>◆ NetSieve</strong> — See everything. Trust nothing. Prove everything.
</p>
