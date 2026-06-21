export default function MetricCards({ metrics }) {
  return (
    <div className="metrics-grid">
      <MetricCard label="Requests ingested" value={metrics.total_ingested?.toLocaleString() || "0"} />
      <MetricCard label="Clusters detected" value={metrics.clusters_detected || 0} color="amber" />
      <MetricCard label="IPs blocked" value={metrics.blocked_ips || 0} color="red" />
      <MetricCard label="Active clusters" value={metrics.active_clusters || 0} color={metrics.active_clusters > 0 ? "red" : "green"} />
    </div>
  );
}
function MetricCard({ label, value, color }) {
  return (
    <div className="metric-card">
      <div className="metric-label">{label}</div>
      <div className={`metric-value${color ? ` metric-value--${color}` : ""}`}>{value}</div>
    </div>
  );
}
