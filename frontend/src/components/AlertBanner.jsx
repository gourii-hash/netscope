export function AlertBanner({ alerts }) {
  const latest = alerts[0];
  if (!latest) return null;
  return (
    <div className="alert-banner">
      <span className="alert-icon">⚠</span>
      <span className="alert-msg">{latest.msg}</span>
      <span className="alert-meta">{latest.time} · {alerts.length} alert{alerts.length > 1 ? "s" : ""}</span>
    </div>
  );
}

export default AlertBanner;
