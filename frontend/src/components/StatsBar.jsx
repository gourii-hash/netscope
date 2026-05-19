function fmt(n) {
  if (n >= 1e9) return (n / 1e9).toFixed(1) + " GB";
  if (n >= 1e6) return (n / 1e6).toFixed(1) + " MB";
  if (n >= 1e3) return (n / 1e3).toFixed(1) + " KB";
  return n + " B";
}

function StatCard({ label, value, color, sub }) {
  return (
    <div className="stat-card">
      <div className="stat-value" style={{ color }}>{value?.toLocaleString()}</div>
      <div className="stat-label">{label}</div>
      {sub && <div className="stat-sub">{sub}</div>}
    </div>
  );
}

export default function StatsBar({ stats }) {
  const total = stats.total || 1;
  const pct = (n) => ((n / total) * 100).toFixed(0) + "%";

  return (
    <div className="stats-bar">
      <StatCard label="Total Packets" value={stats.total} color="#E2E8F0" />
      <StatCard label="TCP" value={stats.tcp} color="#4A9EFF" sub={pct(stats.tcp)} />
      <StatCard label="UDP" value={stats.udp} color="#4AE9A0" sub={pct(stats.udp)} />
      <StatCard label="ICMP" value={stats.icmp} color="#FFB84A" sub={pct(stats.icmp)} />
      <StatCard label="ARP" value={stats.arp} color="#C084FC" sub={pct(stats.arp)} />
      <StatCard label="Data Captured" value={fmt(stats.bytes || 0)} color="#94A3B8" />
    </div>
  );
}
