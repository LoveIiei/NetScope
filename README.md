# NetScope

A fast, native network packet analyser built in Rust with a dark terminal-style GUI.
Captures live traffic, decodes protocol layers, identifies application services, and exports standard `.pcap` files.

---

## Features

| Category | Details |
|---|---|
| **Live capture** | Promiscuous-mode capture on any interface via libpcap |
| **BPF filter** | Kernel-level Berkeley Packet Filter applied at capture start — faster than post-capture filtering |
| **Protocol decoding** | Ethernet, IPv4, IPv6, TCP, UDP, ICMPv4, ICMPv6, ARP |
| **Color-coded rows** | Each protocol has a distinct row background and text color |
| **Live statistics** | Per-protocol packet counts (TCP / UDP / ICMP / ARP) and a rolling packets/sec rate |
| **Display filter** | Case-insensitive substring search across protocol, IP, port, info, and banner fields — updated as you type |
| **Packet detail** | Three-layer breakdown — Ethernet, Network, Transport — shown on row click |
| **Service detection** | Passively identifies HTTP, TLS 1.0–1.3, SSH, FTP, SMTP, DNS-over-TCP, MySQL from TCP payload bytes |
| **Hex dump** | Classic 16-byte offset hex dump with ASCII sidebar |
| **pcap export** | One-click save to a timestamped `capture_YYYYMMDD_HHMMSS.pcap` file (Wireshark-compatible) |
| **Rolling buffer** | Keeps the 50 000 most recent packets; older packets are evicted without blocking the UI |

---

## Protocol Color Scheme

| Protocol | Row Background | Text Color |
|---|---|---|
| TCP | `#081520` | `#4499ff` (blue) |
| UDP | `#081810` | `#44ddaa` (teal) |
| ICMPv4 / ICMPv6 | `#1a1000` | `#ffaa44` (orange) |
| ARP | `#12081a` | `#dd88ff` (purple) |
| Other | `#0c0c0c` | `#888888` (grey) |
| Selected row | `#1a3a28` | — |

---

## Requirements

| Dependency | Version |
|---|---|
| Rust toolchain | 1.80+ (edition 2024) |
| libpcap / libpcap-dev | any recent version |
| A C compiler | for linking libpcap |

**Arch / Manjaro**
```bash
sudo pacman -S libpcap
```

**Debian / Ubuntu**
```bash
sudo apt install libpcap-dev
```

**Fedora / RHEL**
```bash
sudo dnf install libpcap-devel
```

---

## Build

```bash
git clone <repo-url>
cd netscope
cargo build --release
```

The Slint UI is compiled from `ui/appwindow.slint` at build time via `build.rs` — no separate front-end toolchain is needed.

---

## Permissions

Packet capture requires raw socket access.
The cleanest approach is to grant the binary the two necessary Linux capabilities instead of running as root:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip target/release/netscope
./target/release/netscope
```

Alternatively, run with `sudo`:

```bash
sudo ./target/release/netscope
```

> **Note:** `setcap` must be re-applied after every `cargo build` because the binary is replaced.

---

## Usage

### 1 — Select an interface
Choose a network interface from the drop-down in the controls bar (e.g. `eth0`, `wlan0`, `lo`).

### 2 — (Optional) Set a BPF capture filter
Type a standard BPF expression in the **BPF:** field before pressing START.
The filter is applied inside the kernel — only matching packets ever reach the application.

```
tcp port 443          # TLS / HTTPS only
udp port 53           # DNS only
host 192.168.1.1      # traffic to/from a specific host
not arp               # suppress ARP noise
icmp                  # ICMP only
port 80 or port 443   # HTTP + HTTPS
```

### 3 — Start / Stop
Click **▶ START** to begin capture.
Click **■ STOP** to halt the capture thread; the buffer is retained.

### 4 — Display filter (post-capture)
Use the **⏎ Filter:** field to search the current buffer without restarting capture.
Matching is a case-insensitive substring check across: protocol name, source/destination IP, port numbers, info string, and detected service banner.

### 5 — Inspect a packet
Click any row to open the **PACKET DETAIL** panel showing:
- **Ethernet** — source/destination MAC, EtherType
- **Network** — IP version, TTL/hop limit, source/destination address
- **Transport** — port numbers, TCP flags / sequence numbers / window size
- **Service** — detected application protocol banner (HTTP, TLS, SSH, FTP, SMTP, DNS, MySQL)

The **HEX DUMP** panel appears below, showing the full raw packet bytes.

### 6 — Save to pcap
Click **💾 SAVE** at any time (during or after capture).
A standard pcap file is written to the current working directory:

```
capture_20260227_153042.pcap
```

Open it in Wireshark, tcpdump, or any other pcap-compatible tool:

```bash
wireshark capture_20260227_153042.pcap
tcpdump -r capture_20260227_153042.pcap
```

### 7 — Clear
Click **✕ CLEAR** to flush the packet buffer, reset all counters, and close the detail panel.

---

## Live Statistics Bar

The top banner shows five real-time chips:

```
[ TCP 1024 ]  [ UDP 302 ]  [ ICMP 8 ]  [ ARP 14 ]  [ 340 p/s ]
```

The packets/sec rate is recomputed approximately every second from the delta in total packets received.

---

## Project Layout

```
netscope/
├── build.rs              # Runs slint-build to compile the .slint file
├── Cargo.toml
├── ui/
│   └── appwindow.slint   # Full UI definition (layout, colours, callbacks)
└── src/
    ├── main.rs           # Application state, event wiring, UI callbacks
    ├── capture.rs        # libpcap capture loop, BPF filter, packet parsing
    ├── packet.rs         # CapturedPacket struct, Protocol enum
    ├── filter.rs         # Display filter (substring matching)
    ├── export.rs         # pcap file writer
    ├── banner.rs         # Passive service identification from TCP payloads
    └── hex.rs            # Hex dump formatter
```

---

## Tech Stack

| Crate | Role |
|---|---|
| [slint](https://slint.dev) 1.15 | Native cross-platform GUI (compiled from `.slint` DSL) |
| [pcap](https://crates.io/crates/pcap) 2 | libpcap bindings — capture, BPF filter |
| [etherparse](https://crates.io/crates/etherparse) 0.16 | Zero-copy Ethernet / IP / TCP / UDP / ICMP parsing |
| [chrono](https://crates.io/crates/chrono) 0.4 | Timestamp formatting and pcap filename generation |

---

## pcap File Format

Exported files use the standard pcap format (magic `0xa1b2c3d4`, version 2.4, `LINKTYPE_ETHERNET`).
Each packet record includes the original capture timestamp and the full raw bytes (no truncation).

---

## Limitations

- Loopback (`lo`) traffic may require `sudo` even with `setcap` on some kernels.
- Wireless monitor mode is not configured automatically — set your interface to monitor mode manually before starting capture if needed.
- The display filter searches the packet buffer in memory; very large captures (near 50 000 packets) may cause a brief pause while the view rebuilds.

---

## License

MIT
