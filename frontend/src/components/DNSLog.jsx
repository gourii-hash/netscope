export default function DNSLog({ entries }) {
  return (
    <div className="dns-panel">
      <div className="panel-header-row">
        <span className="panel-title">DNS Query Log</span>
        <span className="panel-count">{entries.length} queries</span>
      </div>
      <table className="dns-table">
        <thead>
          <tr>
            <th>Time</th>
            <th>Domain</th>
            <th>Source IP</th>
            <th>Type</th>
          </tr>
        </thead>
        <tbody>
          {entries.map((e, i) => (
            <tr key={i}>
              <td className="col-time">{e.time}</td>
              <td className="dns-domain">{e.domain}</td>
              <td className="ip-cell">{e.src}</td>
              <td>
                <span className={`dns-type-badge dns-${e.type?.toLowerCase()}`}>{e.type}</span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {entries.length === 0 && (
        <div className="empty-state">
          <div className="empty-icon">◉</div>
          <div>No DNS queries captured yet</div>
          <div className="empty-sub">Browse the web and queries will appear here</div>
        </div>
      )}
    </div>
  );
}
