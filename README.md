# NetScope 🔬
### A live network packet analyzer — like Wireshark, but yours

Built from scratch using Python raw sockets (Scapy), WebSockets, and React.

---

## What it does

- **Captures live packets** off your network interface using Scapy/libpcap
- **Decodes protocol layers**: Ethernet → IP → TCP/UDP/ICMP/ARP
- **Identifies services** by port (HTTP, DNS, SSH, MySQL, Redis, etc.)
- **Streams decoded data** over WebSockets to a React dashboard in real time
- **Live analytics**: packets/sec chart, protocol distribution, top talkers
- **TCP connection tracker**: follows SYN → ESTABLISHED → FIN → RESET lifecycle
- **DNS query logger**: every domain your machine resolves, live
- **Port scan detector**: flags SYN floods from a single source IP
- **Pause/resume**: buffer packets while paused, flush on resume
- **Packet detail panel**: click any packet to inspect every decoded field by layer

---

## Architecture

```
NIC / OS
   ↓
Scapy sniffer (background thread)
   ↓  decode: Ethernet → IP → TCP/UDP/ICMP/ARP
Python WebSocket server (asyncio)
   ↓  JSON stream, batched every 100ms
React dashboard (Vite + Recharts)
   ↓
Charts | Packet table | Connection tracker | DNS log
```

The server **never decrypts payloads** — it only reads headers (layers 2–4).

---

## Quick Start

### 1. Backend

```bash
cd backend
pip install -r requirements.txt

# With root (captures real packets):
sudo python3 sniffer.py

# Without root (simulated traffic for dev/demo):
python3 mock_server.py
```

### 2. Frontend

```bash
cd frontend
npm install
npm run dev
# Open http://localhost:5173
```

---

## Project Structure

```
netscope/
├── backend/
│   ├── sniffer.py        # Real packet capture (requires sudo)
│   ├── mock_server.py    # Simulated traffic for dev/demo
│   └── requirements.txt
└── frontend/
    ├── src/
    │   ├── App.jsx
    │   ├── hooks/
    │   │   └── usePacketStream.js   # WebSocket + state management
    │   └── components/
    │       ├── PacketTable.jsx      # Live packet list
    │       ├── PacketDetail.jsx     # Layer-by-layer inspector
    │       ├── StatsBar.jsx         # Top stats row
    │       ├── ChartsPanel.jsx      # Rate + pie + top talkers
    │       ├── ConnectionsPanel.jsx # TCP connection tracker
    │       ├── DNSLog.jsx           # DNS query log
    │       └── AlertBanner.jsx      # Anomaly alerts
    ├── index.html
    ├── package.json
    └── vite.config.js
```

---

## Key Technical Concepts

### Protocol Decoding
Each packet is parsed layer by layer:
- **Ethernet** (14 bytes): src/dst MAC, EtherType
- **IPv4** (20 bytes): src/dst IP, TTL, protocol number
- **TCP** (20 bytes): ports, seq/ack numbers, flags (SYN/ACK/FIN/RST)
- **UDP** (8 bytes): ports, length
- **DNS** (inside UDP port 53): query name, record type

### Port Scan Detection
Tracks SYN packets per source IP in a 10-second sliding window.
If a single IP sends SYN to 10+ distinct ports within that window, an alert fires.

### TCP State Machine
Tracks connection state per (src_ip:port ↔ dst_ip:port) tuple:
```
SYN_SENT → SYN_ACK → ESTABLISHED → FIN_WAIT → CLOSED
                                  → RESET
```

### WebSocket Batching
Instead of emitting each packet individually (which would overwhelm React),
packets are batched every 100ms and sent as a single JSON message.
At 1000 pkt/s, this reduces WebSocket messages from 1000/s to 10/s.

---

## What I Learned

- How TCP/IP headers are structured at the byte level
- How tools like Wireshark use libpcap to capture raw frames
- Non-blocking I/O: running a packet sniffer (blocking) alongside a WebSocket server (async) using threads
- React state management for high-frequency streaming data
- Network anomaly detection heuristics (port scan detection)

---

## Known Limitations

- On WiFi in infrastructure mode, you only capture your own machine's traffic (not other devices on the LAN). This is expected — a proper network tap or monitor mode is needed for promiscuous capture.
- TLS/HTTPS payload is encrypted and not decoded (by design)
- No IPv6 full support yet

---

## Threat Model (what this tool can and can't see)

**Can see:**
- All packet metadata: IPs, ports, flags, timing
- DNS queries (plaintext over UDP/53)
- Unencrypted HTTP content
- TCP connection lifecycle

**Cannot see:**
- TLS-encrypted payloads (HTTPS, SSH, etc.)
- Traffic on other devices (without monitor mode)
- Traffic that bypasses the NIC (e.g. loopback on some OSes)

---

## Resume One-liner

> Built a live network packet analyzer in Python (Scapy/raw sockets) decoding Ethernet→IP→TCP/UDP/ICMP layers, streamed over WebSockets to a React dashboard with real-time charts, TCP connection state tracking, DNS query logging, and port scan anomaly detection handling 1000+ pkt/s via batched emission.
