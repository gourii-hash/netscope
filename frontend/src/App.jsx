import { useState, useMemo } from "react";
import { usePacketStream } from "./hooks/usePacketStream";
import PacketTable from "./components/PacketTable";
import StatsBar from "./components/StatsBar";
import ChartsPanel from "./components/ChartsPanel";
import PacketDetail from "./components/PacketDetail";
import AlertBanner from "./components/AlertBanner";
import ConnectionsPanel from "./components/ConnectionsPanel";
import DNSLog from "./components/DNSLog";

export default function App() {
  const { packets, stats, alerts, connected, paused, togglePause, clearPackets } = usePacketStream();
  const [selected, setSelected] = useState(null);
  const [filter, setFilter] = useState("");
  const [activeTab, setActiveTab] = useState("packets");
  const [protoFilter, setProtoFilter] = useState("ALL");

  const filtered = useMemo(() => {
    let result = packets;
    if (protoFilter !== "ALL") {
      result = result.filter(p => p.proto === protoFilter);
    }
    if (filter.trim()) {
      const q = filter.toLowerCase();
      result = result.filter(p =>
        p.src_ip?.includes(q) || p.dst_ip?.includes(q) ||
        p.service?.toLowerCase().includes(q) ||
        p.proto?.toLowerCase().includes(q) ||
        String(p.src_port)?.includes(q) ||
        String(p.dst_port)?.includes(q) ||
        p.info?.toLowerCase().includes(q) ||
        p.flags?.toLowerCase().includes(q)
      );
    }
    return result;
  }, [packets, filter, protoFilter]);

  return (
    <div className="app">
      <header className="header">
        <div className="header-left">
          <div className="logo">
            <span className="logo-icon">◈</span>
            <span className="logo-text">NetScope</span>
          </div>
          <div className={`conn-badge ${connected ? "live" : "offline"}`}>
            <span className="conn-dot" />
            {connected ? "LIVE" : "OFFLINE"}
          </div>
        </div>
        <div className="header-controls">
          <button className={`btn ${paused ? "btn-resume" : "btn-pause"}`} onClick={togglePause}>
            {paused ? "▶ Resume" : "⏸ Pause"}
          </button>
          <button className="btn btn-ghost" onClick={clearPackets}>⊗ Clear</button>
        </div>
      </header>

      {alerts.length > 0 && <AlertBanner alerts={alerts} />}

      <StatsBar stats={stats} />

      <div className="toolbar">
        <div className="tabs">
          {["packets", "charts", "connections", "dns"].map(t => (
            <button
              key={t}
              className={`tab ${activeTab === t ? "active" : ""}`}
              onClick={() => setActiveTab(t)}
            >
              {t === "packets" && "⬡ Packets"}
              {t === "charts" && "◎ Analytics"}
              {t === "connections" && "⇄ Connections"}
              {t === "dns" && "◉ DNS Log"}
            </button>
          ))}
        </div>

        {activeTab === "packets" && (
          <div className="filter-row">
            <div className="proto-filters">
              {["ALL", "TCP", "UDP", "ICMP", "ARP"].map(p => (
                <button
                  key={p}
                  className={`proto-btn proto-${p.toLowerCase()} ${protoFilter === p ? "active" : ""}`}
                  onClick={() => setProtoFilter(p)}
                >{p}</button>
              ))}
            </div>
            <input
              className="search"
              placeholder="Filter by IP, port, protocol, service..."
              value={filter}
              onChange={e => setFilter(e.target.value)}
            />
            <span className="pkt-count">{filtered.length} packets</span>
          </div>
        )}
      </div>

      <div className="main">
        <div className="content">
          {activeTab === "packets" && (
            <PacketTable packets={filtered} selected={selected} onSelect={setSelected} />
          )}
          {activeTab === "charts" && <ChartsPanel stats={stats} />}
          {activeTab === "connections" && <ConnectionsPanel connections={stats.connections || []} />}
          {activeTab === "dns" && <DNSLog entries={stats.dns_log || []} />}
        </div>

        {selected && (
          <PacketDetail packet={selected} onClose={() => setSelected(null)} />
        )}
      </div>
    </div>
  );
}
