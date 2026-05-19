const PROTO_COLORS = {
  TCP: "#4A9EFF",
  UDP: "#4AE9A0",
  ICMP: "#FFB84A",
  ARP: "#C084FC",
  OTHER: "#94A3B8",
};

const FLAG_COLORS = {
  SYN: "#60A5FA",
  ACK: "#34D399",
  FIN: "#F87171",
  RST: "#EF4444",
  PSH: "#A78BFA",
  URG: "#FBBF24",
};

function FlagBadge({ flag }) {
  return (
    <span className="flag-badge" style={{ background: FLAG_COLORS[flag] + "22", color: FLAG_COLORS[flag] }}>
      {flag}
    </span>
  );
}

export default function PacketTable({ packets, selected, onSelect }) {
  return (
    <div className="packet-table-wrap">
      <table className="packet-table">
        <thead>
          <tr>
            <th>#</th>
            <th>Time</th>
            <th>Proto</th>
            <th>Source</th>
            <th>Destination</th>
            <th>Service</th>
            <th>Flags</th>
            <th>Len</th>
            <th>Info</th>
          </tr>
        </thead>
        <tbody>
          {packets.map(p => (
            <tr
              key={p.id}
              className={`pkt-row proto-row-${p.proto.toLowerCase()} ${selected?.id === p.id ? "selected" : ""}`}
              onClick={() => onSelect(p)}
            >
              <td className="col-id">{p.id}</td>
              <td className="col-time">{p.time}</td>
              <td className="col-proto">
                <span className="proto-pill" style={{ background: PROTO_COLORS[p.proto] + "22", color: PROTO_COLORS[p.proto] }}>
                  {p.proto}
                </span>
              </td>
              <td className="col-ip">
                <span className="ip">{p.src_ip}</span>
                {p.src_port && <span className="port">:{p.src_port}</span>}
              </td>
              <td className="col-ip">
                <span className="ip">{p.dst_ip}</span>
                {p.dst_port && <span className="port">:{p.dst_port}</span>}
              </td>
              <td className="col-service">{p.service || "—"}</td>
              <td className="col-flags">
                {p.flags?.split(" ").filter(Boolean).map(f => <FlagBadge key={f} flag={f} />)}
              </td>
              <td className="col-len">{p.length}</td>
              <td className="col-info">{p.info}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {packets.length === 0 && (
        <div className="empty-state">
          <div className="empty-icon">◈</div>
          <div>No packets captured yet</div>
          <div className="empty-sub">Start the backend server and traffic will appear here</div>
        </div>
      )}
    </div>
  );
}
