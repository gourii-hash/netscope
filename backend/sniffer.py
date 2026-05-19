"""
NetScope - Packet Sniffer Backend
Captures live packets using Scapy, decodes protocol layers,
and streams JSON over WebSockets to the React dashboard.

Run with: sudo python3 sniffer.py
"""

import asyncio
import json
import threading
import time
import collections
from datetime import datetime

try:
    import websockets
except ImportError:
    print("Install websockets: pip install websockets")
    exit(1)

try:
    from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, ARP, Ether, DNS, DNSQR, Raw, wrpcap
    from scapy.layers.http import HTTP
    SCAPY_AVAILABLE = True
except ImportError:
    print("Install scapy: pip install scapy")
    SCAPY_AVAILABLE = False
    exit(1)


# ─── CONFIG ────────────────────────────────────────────────────────────────────
WS_HOST = "localhost"
WS_PORT = 8765
BUFFER_SIZE = 1000       # max packets to keep in ring buffer
BATCH_INTERVAL = 0.1     # emit to clients every 100ms
MAX_RATE = 500           # max packets/sec to forward (drop excess)

# ─── SERVICE MAP ───────────────────────────────────────────────────────────────
PORT_SERVICES = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    465: "SMTPS", 587: "SMTP", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 3306: "MySQL", 5432: "PostgreSQL",
    6379: "Redis", 8080: "HTTP-alt", 8443: "HTTPS-alt",
    27017: "MongoDB", 5672: "RabbitMQ", 9092: "Kafka",
}

# ─── GLOBAL STATE ──────────────────────────────────────────────────────────────
packet_buffer = collections.deque(maxlen=BUFFER_SIZE)
pending_batch = []
pending_lock = threading.Lock()
connected_clients = set()
packet_counter = 0
stats = {
    "total": 0,
    "tcp": 0, "udp": 0, "icmp": 0, "arp": 0, "other": 0,
    "bytes": 0,
    "rate_history": [],          # list of {t, count}
    "top_talkers": {},           # src_ip -> {packets, bytes}
    "dns_log": [],               # last 100 DNS queries
    "connections": {},           # key -> connection state
    "alerts": [],                # anomaly alerts
    "port_scan_tracker": {},     # src_ip -> {ports: set, first_seen: t}
}
stats_lock = threading.Lock()


# ─── PACKET DECODER ────────────────────────────────────────────────────────────

def get_service(port):
    return PORT_SERVICES.get(port, str(port) if port else "")


def decode_packet(pkt, pkt_id):
    """Decode a scapy packet into a clean JSON-serializable dict."""
    p = {
        "id": pkt_id,
        "time": datetime.now().strftime("%H:%M:%S.%f")[:-3],
        "timestamp": time.time(),
        "proto": "OTHER",
        "src_ip": "", "dst_ip": "",
        "src_port": None, "dst_port": None,
        "service": "",
        "flags": "",
        "length": len(pkt),
        "ttl": None,
        "info": "",
        "layers": [],
    }

    # ── Ethernet layer ──
    if pkt.haslayer(Ether):
        eth = pkt[Ether]
        p["src_mac"] = eth.src
        p["dst_mac"] = eth.dst
        p["layers"].append({
            "name": "Ethernet",
            "src_mac": eth.src,
            "dst_mac": eth.dst,
            "ethertype": hex(eth.type),
        })

    # ── ARP ──
    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        p["proto"] = "ARP"
        p["src_ip"] = arp.psrc
        p["dst_ip"] = arp.pdst
        op = "Request" if arp.op == 1 else "Reply"
        p["info"] = f"ARP {op}: Who has {arp.pdst}? Tell {arp.psrc}" if arp.op == 1 else f"ARP Reply: {arp.psrc} is at {arp.hwsrc}"
        p["layers"].append({
            "name": "ARP",
            "op": op,
            "sender_ip": arp.psrc,
            "sender_mac": arp.hwsrc,
            "target_ip": arp.pdst,
            "target_mac": arp.hwdst,
        })
        return p

    # ── IP layer ──
    if pkt.haslayer(IP):
        ip = pkt[IP]
        p["src_ip"] = ip.src
        p["dst_ip"] = ip.dst
        p["ttl"] = ip.ttl
        p["layers"].append({
            "name": "IPv4",
            "src": ip.src,
            "dst": ip.dst,
            "ttl": ip.ttl,
            "id": ip.id,
            "flags": str(ip.flags),
            "frag": ip.frag,
            "proto": ip.proto,
            "len": ip.len,
            "checksum": hex(ip.chksum) if ip.chksum else "0x0",
        })

    elif pkt.haslayer(IPv6):
        ip6 = pkt[IPv6]
        p["src_ip"] = ip6.src
        p["dst_ip"] = ip6.dst
        p["layers"].append({"name": "IPv6", "src": ip6.src, "dst": ip6.dst, "hlim": ip6.hlim})

    # ── ICMP ──
    if pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        p["proto"] = "ICMP"
        type_map = {0: "Echo Reply", 3: "Dest Unreachable", 8: "Echo Request", 11: "TTL Exceeded"}
        t = type_map.get(icmp.type, f"Type {icmp.type}")
        p["info"] = f"ICMP {t}"
        p["layers"].append({"name": "ICMP", "type": icmp.type, "code": icmp.code, "description": t})
        return p

    # ── TCP ──
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        p["proto"] = "TCP"
        p["src_port"] = tcp.sport
        p["dst_port"] = tcp.dport
        p["service"] = get_service(tcp.dport) or get_service(tcp.sport)

        flag_map = {"S": "SYN", "A": "ACK", "F": "FIN", "R": "RST", "P": "PSH", "U": "URG"}
        flags_str = str(tcp.flags)
        flags = [flag_map[f] for f in flags_str if f in flag_map]
        p["flags"] = " ".join(flags)

        p["layers"].append({
            "name": "TCP",
            "src_port": tcp.sport,
            "dst_port": tcp.dport,
            "seq": tcp.seq,
            "ack": tcp.ack,
            "flags": p["flags"],
            "window": tcp.window,
            "checksum": hex(tcp.chksum) if tcp.chksum else "0x0",
        })

        p["info"] = f"{p['service'] or tcp.sport} → {p['service'] or tcp.dport} [{p['flags']}] Seq={tcp.seq}"
        return p

    # ── UDP ──
    if pkt.haslayer(UDP):
        udp = pkt[UDP]
        p["proto"] = "UDP"
        p["src_port"] = udp.sport
        p["dst_port"] = udp.dport
        p["service"] = get_service(udp.dport) or get_service(udp.sport)
        p["layers"].append({
            "name": "UDP",
            "src_port": udp.sport,
            "dst_port": udp.dport,
            "length": udp.len,
            "checksum": hex(udp.chksum) if udp.chksum else "0x0",
        })

        # ── DNS inside UDP ──
        if pkt.haslayer(DNS):
            dns = pkt[DNS]
            if pkt.haslayer(DNSQR) and dns.qr == 0:
                qname = pkt[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
                p["info"] = f"DNS Query: {qname}"
                p["dns_query"] = qname
                p["layers"].append({"name": "DNS", "type": "Query", "domain": qname})
                with stats_lock:
                    stats["dns_log"].insert(0, {
                        "time": p["time"], "domain": qname,
                        "src": p["src_ip"], "type": "Query"
                    })
                    stats["dns_log"] = stats["dns_log"][:100]
            elif dns.qr == 1:
                p["info"] = f"DNS Response"
                p["layers"].append({"name": "DNS", "type": "Response", "answers": dns.ancount})
        else:
            p["info"] = f"UDP {udp.sport} → {udp.dport} Len={udp.len}"
        return p

    p["info"] = f"Unknown protocol"
    return p


# ─── ANOMALY DETECTION ────────────────────────────────────────────────────────

def check_port_scan(decoded):
    """Detect if a source IP is scanning multiple ports rapidly."""
    if decoded["proto"] != "TCP" or "SYN" not in decoded["flags"] or "ACK" in decoded["flags"]:
        return None
    if not decoded["src_ip"] or not decoded["dst_port"]:
        return None

    src = decoded["src_ip"]
    now = time.time()

    with stats_lock:
        if src not in stats["port_scan_tracker"]:
            stats["port_scan_tracker"][src] = {"ports": set(), "first_seen": now}
        tracker = stats["port_scan_tracker"][src]

        # reset window after 10 seconds
        if now - tracker["first_seen"] > 10:
            tracker["ports"] = set()
            tracker["first_seen"] = now

        tracker["ports"].add(decoded["dst_port"])

        if len(tracker["ports"]) >= 10:
            alert = {
                "time": decoded["time"],
                "type": "PORT_SCAN",
                "src": src,
                "ports_scanned": len(tracker["ports"]),
                "msg": f"Possible port scan from {src} — {len(tracker['ports'])} ports in 10s"
            }
            # only alert once per src per window
            if not any(a["src"] == src and a["type"] == "PORT_SCAN" for a in stats["alerts"][-5:]):
                stats["alerts"].insert(0, alert)
                stats["alerts"] = stats["alerts"][:50]
                return alert
    return None


# ─── STATS UPDATE ────────────────────────────────────────────────────────────

def update_stats(decoded):
    with stats_lock:
        proto = decoded["proto"].lower()
        stats["total"] += 1
        stats["bytes"] += decoded["length"]
        if proto in stats:
            stats[proto] += 1
        else:
            stats["other"] += 1

        # top talkers
        src = decoded.get("src_ip", "")
        if src:
            if src not in stats["top_talkers"]:
                stats["top_talkers"][src] = {"packets": 0, "bytes": 0}
            stats["top_talkers"][src]["packets"] += 1
            stats["top_talkers"][src]["bytes"] += decoded["length"]

        # tcp connection tracking
        if decoded["proto"] == "TCP":
            key = f"{decoded['src_ip']}:{decoded['src_port']}↔{decoded['dst_ip']}:{decoded['dst_port']}"
            flags = decoded.get("flags", "")
            if key not in stats["connections"]:
                stats["connections"][key] = {"state": "UNKNOWN", "src": decoded["src_ip"],
                                              "dst": decoded["dst_ip"], "sport": decoded["src_port"],
                                              "dport": decoded["dst_port"], "service": decoded["service"]}
            conn = stats["connections"][key]
            if "SYN" in flags and "ACK" not in flags:
                conn["state"] = "SYN_SENT"
            elif "SYN" in flags and "ACK" in flags:
                conn["state"] = "SYN_ACK"
            elif "ACK" in flags and conn["state"] == "SYN_ACK":
                conn["state"] = "ESTABLISHED"
            elif "FIN" in flags:
                conn["state"] = "FIN_WAIT"
            elif "RST" in flags:
                conn["state"] = "RESET"

        # rate history (bucket by second)
        now_sec = int(time.time())
        if stats["rate_history"] and stats["rate_history"][-1]["t"] == now_sec:
            stats["rate_history"][-1]["count"] += 1
        else:
            stats["rate_history"].append({"t": now_sec, "count": 1})
            stats["rate_history"] = stats["rate_history"][-60:]


# ─── PACKET CALLBACK ─────────────────────────────────────────────────────────

def on_packet(pkt):
    global packet_counter
    packet_counter += 1
    pkt_id = packet_counter

    decoded = decode_packet(pkt, pkt_id)
    update_stats(decoded)
    alert = check_port_scan(decoded)

    packet_buffer.append(decoded)

    with pending_lock:
        pending_batch.append({
            "type": "packet",
            "data": decoded,
            "alert": alert,
        })


# ─── WEBSOCKET SERVER ────────────────────────────────────────────────────────

async def send_stats_snapshot(ws):
    """Send current stats to a newly connected client."""
    with stats_lock:
        top = sorted(stats["top_talkers"].items(),
                     key=lambda x: x[1]["packets"], reverse=True)[:15]
        conns = list(stats["connections"].values())[-50:]
        payload = {
            "type": "stats_snapshot",
            "data": {
                "total": stats["total"],
                "tcp": stats["tcp"],
                "udp": stats["udp"],
                "icmp": stats["icmp"],
                "arp": stats["arp"],
                "other": stats["other"],
                "bytes": stats["bytes"],
                "rate_history": stats["rate_history"],
                "top_talkers": [{"ip": k, **v} for k, v in top],
                "dns_log": stats["dns_log"][:30],
                "connections": conns,
                "alerts": stats["alerts"][:20],
            }
        }
    await ws.send(json.dumps(payload))


async def handler(websocket):
    connected_clients.add(websocket)
    print(f"[+] Client connected. Total: {len(connected_clients)}")

    # send buffered packets on connect
    replay = list(packet_buffer)[-200:]
    if replay:
        await websocket.send(json.dumps({"type": "replay", "data": replay}))

    await send_stats_snapshot(websocket)

    try:
        async for message in websocket:
            try:
                msg = json.loads(message)
                if msg.get("type") == "export_pcap":
                    pkts = list(packet_buffer)
                    # PCAP export triggered from client
                    print("[i] PCAP export requested")
                elif msg.get("type") == "clear":
                    with stats_lock:
                        stats["alerts"].clear()
            except Exception:
                pass
    except Exception:
        pass
    finally:
        connected_clients.discard(websocket)
        print(f"[-] Client disconnected. Total: {len(connected_clients)}")


async def broadcast_loop():
    """Batch-emit pending packets every BATCH_INTERVAL seconds."""
    while True:
        await asyncio.sleep(BATCH_INTERVAL)
        if not connected_clients:
            continue

        with pending_lock:
            batch = pending_batch.copy()
            pending_batch.clear()

        if not batch:
            continue

        # also attach fresh stats every batch
        with stats_lock:
            top = sorted(stats["top_talkers"].items(),
                         key=lambda x: x[1]["packets"], reverse=True)[:15]
            stats_payload = {
                "total": stats["total"],
                "tcp": stats["tcp"],
                "udp": stats["udp"],
                "icmp": stats["icmp"],
                "arp": stats["arp"],
                "other": stats["other"],
                "bytes": stats["bytes"],
                "rate_history": stats["rate_history"][-60:],
                "top_talkers": [{"ip": k, **v} for k, v in top],
                "dns_log": stats["dns_log"][:30],
                "alerts": stats["alerts"][:20],
            }

        msg = json.dumps({
            "type": "batch",
            "packets": [b["data"] for b in batch],
            "alerts": [b["alert"] for b in batch if b.get("alert")],
            "stats": stats_payload,
        })

        dead = set()
        for ws in connected_clients:
            try:
                await ws.send(msg)
            except Exception:
                dead.add(ws)
        connected_clients -= dead


def start_sniffer():
    """Run scapy sniffer in a background thread."""
    print("[*] Starting packet capture... (requires root)")
    print("[*] Press Ctrl+C to stop\n")
    sniff(prn=on_packet, store=False)


async def main():
    sniffer_thread = threading.Thread(target=start_sniffer, daemon=True)
    sniffer_thread.start()

    print(f"[*] WebSocket server running on ws://{WS_HOST}:{WS_PORT}")

    async with websockets.serve(handler, WS_HOST, WS_PORT):
        await broadcast_loop()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[*] Shutting down.")
