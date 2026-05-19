import {
  LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell, Legend,
} from "recharts";

const PIE_COLORS = {
  TCP: "#4A9EFF", UDP: "#4AE9A0", ICMP: "#FFB84A", ARP: "#C084FC", other: "#64748B",
};

function fmt(n) {
  if (n >= 1e6) return (n / 1e6).toFixed(1) + " MB";
  if (n >= 1e3) return (n / 1e3).toFixed(1) + " KB";
  return n + " B";
}

export default function ChartsPanel({ stats }) {
  const pieData = ["tcp", "udp", "icmp", "arp", "other"]
    .map(k => ({ name: k.toUpperCase(), value: stats[k] || 0 }))
    .filter(d => d.value > 0);

  const rateData = (stats.rate_history || []).map((r, i) => ({
    t: i, count: r.count,
  }));

  const talkers = (stats.top_talkers || []).slice(0, 10);

  return (
    <div className="charts-panel">
      <div className="charts-grid">

        <div className="chart-card">
          <div className="chart-title">Traffic Rate (packets/sec)</div>
          <ResponsiveContainer width="100%" height={200}>
            <LineChart data={rateData}>
              <XAxis dataKey="t" hide />
              <YAxis width={40} tick={{ fill: "#64748B", fontSize: 11 }} />
              <Tooltip
                contentStyle={{ background: "#0F172A", border: "1px solid #1E293B", borderRadius: 8 }}
                labelStyle={{ color: "#64748B" }}
                itemStyle={{ color: "#4A9EFF" }}
                formatter={(v) => [v, "pkt/s"]}
              />
              <Line type="monotone" dataKey="count" stroke="#4A9EFF" strokeWidth={2}
                dot={false} animationDuration={300} />
            </LineChart>
          </ResponsiveContainer>
        </div>

        <div className="chart-card">
          <div className="chart-title">Protocol Distribution</div>
          <ResponsiveContainer width="100%" height={200}>
            <PieChart>
              <Pie data={pieData} dataKey="value" cx="50%" cy="50%" outerRadius={75}
                labelLine={false} label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}>
                {pieData.map((entry) => (
                  <Cell key={entry.name} fill={PIE_COLORS[entry.name] || "#64748B"} />
                ))}
              </Pie>
              <Tooltip
                contentStyle={{ background: "#0F172A", border: "1px solid #1E293B", borderRadius: 8 }}
                itemStyle={{ color: "#E2E8F0" }}
              />
            </PieChart>
          </ResponsiveContainer>
        </div>

        <div className="chart-card chart-wide">
          <div className="chart-title">Top Talkers</div>
          <table className="talkers-table">
            <thead>
              <tr>
                <th>Rank</th>
                <th>Source IP</th>
                <th>Packets</th>
                <th>Bytes</th>
                <th>Share</th>
              </tr>
            </thead>
            <tbody>
              {talkers.map((t, i) => {
                const maxPkts = talkers[0]?.packets || 1;
                const pct = ((t.packets / maxPkts) * 100).toFixed(0);
                return (
                  <tr key={t.ip}>
                    <td className="rank-cell">#{i + 1}</td>
                    <td className="ip-cell">{t.ip}</td>
                    <td>{t.packets?.toLocaleString()}</td>
                    <td>{fmt(t.bytes || 0)}</td>
                    <td>
                      <div className="bar-wrap">
                        <div className="bar-fill" style={{ width: pct + "%", background: i === 0 ? "#4A9EFF" : "#1E40AF" }} />
                        <span className="bar-pct">{pct}%</span>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {talkers.length === 0 && <div className="empty-sub" style={{ padding: "1rem" }}>No data yet</div>}
        </div>

      </div>
    </div>
  );
}
