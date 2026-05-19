const STATE_COLORS = {
  ESTABLISHED: "#4AE9A0",
  SYN_SENT: "#4A9EFF",
  SYN_ACK: "#60A5FA",
  FIN_WAIT: "#FFB84A",
  RESET: "#F87171",
  UNKNOWN: "#64748B",
};

export default function ConnectionsPanel({ connections }) {
  const conns = Array.isArray(connections) ? connections.slice(0, 100) : [];

  return (
    <div className="connections-panel">
      <div className="panel-header-row">
        <span className="panel-title">TCP Connections</span>
        <span className="panel-count">{conns.length} tracked</span>
      </div>
      <table className="conn-table">
        <thead>
          <tr>
            <th>Source</th>
            <th>→</th>
            <th>Destination</th>
            <th>Service</th>
            <th>State</th>
          </tr>
        </thead>
        <tbody>
          {conns.map((c, i) => (
            <tr key={i}>
              <td className="ip-cell">{c.src}<span className="port">:{c.sport}</span></td>
              <td className="arrow-cell">⇄</td>
              <td className="ip-cell">{c.dst}<span className="port">:{c.dport}</span></td>
              <td>{c.service || "—"}</td>
              <td>
                <span className="state-badge" style={{
                  color: STATE_COLORS[c.state] || "#64748B",
                  background: (STATE_COLORS[c.state] || "#64748B") + "18"
                }}>
                  {c.state}
                </span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {conns.length === 0 && (
        <div className="empty-sub" style={{ padding: "2rem", textAlign: "center" }}>
          No TCP connections tracked yet
        </div>
      )}
    </div>
  );
}
