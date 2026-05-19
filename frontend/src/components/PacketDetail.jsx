const LAYER_COLORS = {
  Ethernet: "#7C3AED",
  IPv4: "#1D4ED8",
  IPv6: "#0369A1",
  TCP: "#0D9488",
  UDP: "#059669",
  ICMP: "#D97706",
  ARP: "#7C3AED",
  DNS: "#BE185D",
};

function LayerBlock({ layer }) {
  const color = LAYER_COLORS[layer.name] || "#475569";
  const fields = Object.entries(layer).filter(([k]) => k !== "name");

  return (
    <div className="layer-block">
      <div className="layer-header" style={{ borderLeftColor: color, color }}>
        <span className="layer-icon">▸</span> {layer.name}
      </div>
      <div className="layer-fields">
        {fields.map(([k, v]) => (
          <div className="field-row" key={k}>
            <span className="field-key">{k.replace(/_/g, " ")}</span>
            <span className="field-val">{String(v)}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

export default function PacketDetail({ packet, onClose }) {
  return (
    <div className="detail-panel">
      <div className="detail-header">
        <div className="detail-title">
          <span className="detail-id">#{packet.id}</span>
          <span className="detail-proto">{packet.proto}</span>
        </div>
        <button className="close-btn" onClick={onClose}>✕</button>
      </div>

      <div className="detail-summary">
        <div className="summary-row">
          <span className="summary-label">Time</span>
          <span className="summary-val">{packet.time}</span>
        </div>
        <div className="summary-row">
          <span className="summary-label">Source</span>
          <span className="summary-val">{packet.src_ip}{packet.src_port ? `:${packet.src_port}` : ""}</span>
        </div>
        <div className="summary-row">
          <span className="summary-label">Destination</span>
          <span className="summary-val">{packet.dst_ip}{packet.dst_port ? `:${packet.dst_port}` : ""}</span>
        </div>
        {packet.service && (
          <div className="summary-row">
            <span className="summary-label">Service</span>
            <span className="summary-val service-badge">{packet.service}</span>
          </div>
        )}
        {packet.flags && (
          <div className="summary-row">
            <span className="summary-label">Flags</span>
            <span className="summary-val">{packet.flags}</span>
          </div>
        )}
        <div className="summary-row">
          <span className="summary-label">Length</span>
          <span className="summary-val">{packet.length} bytes</span>
        </div>
        {packet.ttl && (
          <div className="summary-row">
            <span className="summary-label">TTL</span>
            <span className="summary-val">{packet.ttl}</span>
          </div>
        )}
        <div className="summary-row">
          <span className="summary-label">Info</span>
          <span className="summary-val info-text">{packet.info}</span>
        </div>
      </div>

      <div className="detail-section-title">Protocol Layers</div>
      <div className="layers-list">
        {(packet.layers || []).map((layer, i) => (
          <LayerBlock key={i} layer={layer} />
        ))}
      </div>
    </div>
  );
}
