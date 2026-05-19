"""
NetScope - Mock Packet Generator
Simulates realistic network traffic for development/demo.
Run instead of sniffer.py when you don't have root access.

Run with: python3 mock_server.py
"""

import asyncio
import json
import random
import time
import collections
from datetime import datetime

try:
    import websockets
except ImportError:
    print("Install websockets: pip install websockets")
    exit(1)

WS_HOST = "localhost"
WS_PORT = 8765
BATCH_INTERVAL = 0.3

connected_clients = set()
packet_buffer = collections.deque(maxlen=1000)
packet_counter = 0
stats = {
    "total": 0, "tcp": 0, "udp": 0, "icmp": 0, "arp": 0, "other": 0,
    "bytes": 0, "rate_history": [], "top_talkers": {},
    "dns_log": [], "connections": {}, "alerts": [],
}

DOMAINS = [
    "google.com", "youtube.com", "facebook.com", "twitter.com",
    "github.com", "stackoverflow.com", "reddit.com", "amazon.com",
    "netflix.com", "cloudflare.com", "fastly.com", "akamai.com",
    "doubleclick.net", "googlesyndication.com", "analytics.google.com",
]

INTERNAL_IPS = [f"192.168.1.{i}" for i in range(2, 20)]
EXTERNAL_IPS = [
    "142.250.80.46", "31.13.72.36", "104.16.123.96", "52.94.236.248",
    "151.101.1.140", "13.107.42.14", "216.58.213.46", "172.217.14.206",
]
MY_IP = "192.168.1.100"

SERVICES = {80: "HTTP", 443: "HTTPS", 53: "DNS", 22: "SSH",
            3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis",
            8080: "HTTP-alt", 27017: "MongoDB"}

FLAG_SEQUENCES = [
    ["SYN"], ["SYN ACK"], ["ACK"], ["ACK PSH"], ["ACK PSH"], ["FIN ACK"],
]


def make_packet():
    global packet_counter
    packet_counter += 1
    now = datetime.now()

    proto_weights = ["TCP"] * 55 + ["UDP"] * 25 + ["ICMP"] * 10 + ["ARP"] * 10
    proto = random.choice(proto_weights)

    length = random.randint(64, 1500)
    src_ip = random.choice(INTERNAL_IPS + [MY_IP])
    dst_ip = random.choice(EXTERNAL_IPS + INTERNAL_IPS)

    p = {
        "id": packet_counter,
        "time": now.strftime("%H:%M:%S.%f")[:-3],
        "timestamp": time.time(),
        "proto": proto,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": None, "dst_port": None,
        "service": "", "flags": "",
        "length": length, "ttl": random.randint(32, 128),
        "info": "", "layers": [],
        "src_mac": ":".join([f"{random.randint(0,255):02x}" for _ in range(6)]),
        "dst_mac": "ff:ff:ff:ff:ff:ff" if proto == "ARP" else ":".join([f"{random.randint(0,255):02x}" for _ in range(6)]),
    }

    p["layers"].append({
        "name": "Ethernet",
        "src_mac": p["src_mac"], "dst_mac": p["dst_mac"],
        "ethertype": "0x0800",
    })

    if proto == "ARP":
        op = random.choice(["Request", "Reply"])
        p["src_ip"] = random.choice(INTERNAL_IPS)
        p["dst_ip"] = random.choice(INTERNAL_IPS)
        p["info"] = f"ARP {op}: Who has {p['dst_ip']}?"
        p["layers"].append({"name": "ARP", "op": op,
                            "sender_ip": p["src_ip"], "target_ip": p["dst_ip"]})
        return p

    p["layers"].append({
        "name": "IPv4", "src": src_ip, "dst": dst_ip,
        "ttl": p["ttl"], "id": random.randint(1000, 60000),
        "flags": "DF", "frag": 0, "proto": 6 if proto == "TCP" else 17,
        "len": length, "checksum": hex(random.randint(0x1000, 0xFFFF)),
    })

    if proto == "ICMP":
        t = random.choice([0, 8])
        desc = "Echo Reply" if t == 0 else "Echo Request"
        p["info"] = f"ICMP {desc}"
        p["layers"].append({"name": "ICMP", "type": t, "code": 0, "description": desc})
        return p

    if proto == "TCP":
        dport = random.choice(list(SERVICES.keys()) + [random.randint(1024, 65535)])
        sport = random.randint(49152, 65535)
        flags = random.choice(["SYN", "SYN ACK", "ACK", "ACK PSH", "FIN ACK", "RST"])
        service = SERVICES.get(dport, "")
        p["src_port"] = sport
        p["dst_port"] = dport
        p["service"] = service
        p["flags"] = flags
        p["info"] = f"{service or sport} → {service or dport} [{flags}]"
        p["layers"].append({
            "name": "TCP", "src_port": sport, "dst_port": dport,
            "seq": random.randint(1, 2**32), "ack": random.randint(1, 2**32),
            "flags": flags, "window": 65535,
            "checksum": hex(random.randint(0x1000, 0xFFFF)),
        })

        # connection tracking
        key = f"{src_ip}:{sport}↔{dst_ip}:{dport}"
        state = "ESTABLISHED"
        if "SYN" in flags and "ACK" not in flags:
            state = "SYN_SENT"
        elif "SYN" in flags and "ACK" in flags:
            state = "SYN_ACK"
        elif "FIN" in flags:
            state = "FIN_WAIT"
        elif "RST" in flags:
            state = "RESET"
        stats["connections"][key] = {
            "state": state, "src": src_ip, "dst": dst_ip,
            "sport": sport, "dport": dport, "service": service
        }

    elif proto == "UDP":
        # 30% chance DNS
        if random.random() < 0.3:
            domain = random.choice(DOMAINS)
            p["src_port"] = random.randint(49152, 65535)
            p["dst_port"] = 53
            p["service"] = "DNS"
            p["dns_query"] = domain
            p["info"] = f"DNS Query: {domain}"
            p["layers"].append({"name": "UDP", "src_port": p["src_port"], "dst_port": 53,
                                 "length": length, "checksum": hex(random.randint(0x1000, 0xFFFF))})
            p["layers"].append({"name": "DNS", "type": "Query", "domain": domain})
            stats["dns_log"].insert(0, {"time": p["time"], "domain": domain,
                                        "src": src_ip, "type": "Query"})
            stats["dns_log"] = stats["dns_log"][:100]
        else:
            sport = random.randint(49152, 65535)
            dport = random.randint(1024, 65535)
            p["src_port"] = sport
            p["dst_port"] = dport
            p["info"] = f"UDP {sport} → {dport}"
            p["layers"].append({"name": "UDP", "src_port": sport, "dst_port": dport,
                                 "length": length, "checksum": hex(random.randint(0x1000, 0xFFFF))})

    return p


def simulate_port_scan():
    """Occasionally generate a burst of SYN packets from one IP."""
    src = random.choice(EXTERNAL_IPS)
    packets = []
    for port in random.sample(range(1, 10000), 15):
        global packet_counter
        packet_counter += 1
        p = {
            "id": packet_counter,
            "time": datetime.now().strftime("%H:%M:%S.%f")[:-3],
            "timestamp": time.time(),
            "proto": "TCP", "src_ip": src, "dst_ip": MY_IP,
            "src_port": random.randint(49152, 65535), "dst_port": port,
            "service": SERVICES.get(port, ""), "flags": "SYN",
            "length": 60, "ttl": 128, "info": f"TCP SYN → {port}",
            "layers": [
                {"name": "Ethernet", "src_mac": "aa:bb:cc:dd:ee:ff", "dst_mac": "ff:ff:ff:ff:ff:ff", "ethertype": "0x0800"},
                {"name": "IPv4", "src": src, "dst": MY_IP, "ttl": 128, "proto": 6, "len": 60, "checksum": "0xabcd"},
                {"name": "TCP", "src_port": random.randint(49152, 65535), "dst_port": port,
                 "seq": random.randint(1, 2**32), "ack": 0, "flags": "SYN", "window": 8192, "checksum": "0xef01"},
            ]
        }
        packets.append(p)
    return src, packets


def update_stats(p):
    proto = p["proto"].lower()
    stats["total"] += 1
    stats["bytes"] += p["length"]
    if proto in stats:
        stats[proto] += 1
    else:
        stats["other"] += 1

    src = p.get("src_ip", "")
    if src:
        if src not in stats["top_talkers"]:
            stats["top_talkers"][src] = {"packets": 0, "bytes": 0}
        stats["top_talkers"][src]["packets"] += 1
        stats["top_talkers"][src]["bytes"] += p["length"]

    now_sec = int(time.time())
    if stats["rate_history"] and stats["rate_history"][-1]["t"] == now_sec:
        stats["rate_history"][-1]["count"] += 1
    else:
        stats["rate_history"].append({"t": now_sec, "count": 1})
        stats["rate_history"] = stats["rate_history"][-60:]


async def packet_generator():
    """Generate fake packets at a realistic rate."""
    global connected_clients
    scan_countdown = random.randint(30, 60)
    while True:
        # generate 5-20 packets per batch
        batch_packets = []
        alerts = []
        count = random.randint(5, 20)

        scan_countdown -= 1
        if scan_countdown <= 0:
            src, scan_pkts = simulate_port_scan()
            for p in scan_pkts:
                update_stats(p)
                packet_buffer.append(p)
                batch_packets.append(p)
            alert = {
                "time": datetime.now().strftime("%H:%M:%S"),
                "type": "PORT_SCAN",
                "src": src,
                "ports_scanned": len(scan_pkts),
                "msg": f"⚠ Possible port scan from {src} — {len(scan_pkts)} ports scanned"
            }
            alerts.append(alert)
            stats["alerts"].insert(0, alert)
            stats["alerts"] = stats["alerts"][:50]
            scan_countdown = random.randint(40, 80)

        for _ in range(count):
            p = make_packet()
            update_stats(p)
            packet_buffer.append(p)
            batch_packets.append(p)

        if connected_clients:
            top = sorted(stats["top_talkers"].items(),
                         key=lambda x: x[1]["packets"], reverse=True)[:15]
            conns = list(stats["connections"].values())[-50:]

            msg = json.dumps({
                "type": "batch",
                "packets": batch_packets,
                "alerts": alerts,
                "stats": {
                    "total": stats["total"],
                    "tcp": stats["tcp"], "udp": stats["udp"],
                    "icmp": stats["icmp"], "arp": stats["arp"], "other": stats["other"],
                    "bytes": stats["bytes"],
                    "rate_history": stats["rate_history"][-60:],
                    "top_talkers": [{"ip": k, **v} for k, v in top],
                    "dns_log": stats["dns_log"][:30],
                    "connections": conns,
                    "alerts": stats["alerts"][:20],
                },
            })
            dead = set()
            for ws in connected_clients:
                try:
                    await ws.send(msg)
                except Exception:
                    dead.add(ws)
            connected_clients -= dead

        await asyncio.sleep(BATCH_INTERVAL)


async def handler(websocket):
    connected_clients.add(websocket)
    print(f"[+] Client connected ({len(connected_clients)} total)")

    replay = list(packet_buffer)[-200:]
    if replay:
        await websocket.send(json.dumps({"type": "replay", "data": replay}))

    top = sorted(stats["top_talkers"].items(), key=lambda x: x[1]["packets"], reverse=True)[:15]
    await websocket.send(json.dumps({
        "type": "stats_snapshot",
        "data": {
            "total": stats["total"], "tcp": stats["tcp"], "udp": stats["udp"],
            "icmp": stats["icmp"], "arp": stats["arp"], "other": stats["other"],
            "bytes": stats["bytes"], "rate_history": stats["rate_history"],
            "top_talkers": [{"ip": k, **v} for k, v in top],
            "dns_log": stats["dns_log"][:30],
            "connections": list(stats["connections"].values())[-50:],
            "alerts": stats["alerts"][:20],
        }
    }))

    try:
        async for _ in websocket:
            pass
    except Exception:
        pass
    finally:
        connected_clients.discard(websocket)
        print(f"[-] Client disconnected ({len(connected_clients)} total)")


async def main():
    print("╔══════════════════════════════════════╗")
    print("║   NetScope — Mock Packet Server      ║")
    print(f"║   ws://{WS_HOST}:{WS_PORT}               ║")
    print("║   Open the React dashboard now       ║")
    print("╚══════════════════════════════════════╝\n")

    async with websockets.serve(handler, WS_HOST, WS_PORT):
        await packet_generator()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[*] Stopped.")
