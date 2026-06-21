// MetricCards.jsx
export function MetricCards({ metrics }) {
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
      <div className={`metric-value ${color ? `metric-value--${color}` : ""}`}>{value}</div>
    </div>
  );
}

// AlertBanner.jsx
export function AlertBanner({ alert, onBlock, onAnalyze, onDismiss }) {
  return (
    <div className="alert-banner" role="alert">
      <div className="alert-header">
        <span className="alert-icon" aria-hidden="true">⚠</span>
        <span className="alert-title">ResProxy attack detected</span>
        <button className="btn-icon" onClick={onDismiss} aria-label="Dismiss alert">✕</button>
      </div>
      <p className="alert-message">{alert.message}</p>
      <div className="alert-actions">
        <button className="btn btn-danger" onClick={onBlock}>Block cluster</button>
        <button className="btn btn-ghost" onClick={onAnalyze}>AI deep analysis</button>
      </div>
    </div>
  );
}

// LiveFeed.jsx
const FILTER_OPTS = [
  { key: "all", label: "All traffic" },
  { key: "attack", label: "Attacks only" },
  { key: "normal", label: "Normal only" },
];

export function LiveFeed({ feed, filter, onFilterChange }) {
  const visible = filter === "all" ? feed : feed.filter(i => i.type === filter);
  return (
    <div className="card">
      <div className="card-header">
        <span className="card-title">Live request feed</span>
        <div className="filter-row">
          {FILTER_OPTS.map(o => (
            <button
              key={o.key}
              className={`filter-btn ${filter === o.key ? "filter-btn--active" : ""}`}
              onClick={() => onFilterChange(o.key)}
            >
              {o.label}
            </button>
          ))}
        </div>
      </div>
      <div className="feed-list" aria-live="polite" aria-label="Live traffic feed">
        {visible.slice(0, 40).map(item => (
          <div key={item.id} className={`feed-item ${item.type === "attack" ? "feed-item--attack" : ""}`}>
            <span className={`feed-dot ${item.type === "attack" ? "feed-dot--red" : "feed-dot--gray"}`} aria-hidden="true" />
            <span className="feed-ip">{item.ip}</span>
            <span className="feed-sep">·</span>
            <span className="feed-ep">{item.endpoint}</span>
            <span className="feed-sep">·</span>
            <span className={`feed-status ${item.status >= 400 ? "feed-status--bad" : ""}`}>{item.status}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

// ClusterTable.jsx
export function ClusterTable({ clusters, onBlock }) {
  return (
    <div className="card">
      <div className="card-title" style={{ marginBottom: "12px" }}>Behavioral clusters</div>
      <table className="cluster-table">
        <thead>
          <tr>
            <th>ID</th><th>IPs</th><th>Window</th><th>Endpoint</th><th>Verdict</th><th></th>
          </tr>
        </thead>
        <tbody>
          {clusters.length === 0 && (
            <tr><td colSpan={6} className="empty-row">No clusters detected yet</td></tr>
          )}
          {clusters.slice(0, 10).map(c => (
            <tr key={c.id}>
              <td className="mono">{c.id}</td>
              <td>{c.n_ips}</td>
              <td>{c.window_seconds}s</td>
              <td className="ep-cell">{c.endpoint}</td>
              <td>
                <span className={`tag tag--${
                  c.verdict === "ATTACK" ? "red" :
                  c.verdict === "BLOCKED" ? "green" : "amber"
                }`}>{c.verdict}</span>
              </td>
              <td>
                {c.status === "active" && (
                  <button className="btn-sm btn-sm--danger" onClick={() => onBlock(c.id)}>Block</button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// AIAnalystPanel.jsx
export function AIAnalystPanel({ analysis, isLoading }) {
  if (isLoading) {
    return (
      <div className="ai-panel">
        <div className="ai-header">
          <span className="ai-icon" aria-hidden="true">◉</span>
          <span className="ai-title">AI threat analyst</span>
          <span className="pill pill-warn">Analyzing...</span>
        </div>
        <p className="ai-thinking">Sending behavioral fingerprint to Claude for analysis...</p>
      </div>
    );
  }
  if (!analysis) return null;
  return (
    <div className="ai-panel">
      <div className="ai-header">
        <span className="ai-icon" aria-hidden="true">◉</span>
        <span className="ai-title">AI threat analyst</span>
        <span className="pill pill-ok">Analysis complete</span>
        {analysis.offline && <span className="pill pill-warn" style={{ marginLeft: 4 }}>Offline mode</span>}
      </div>
      <p className="ai-summary">{analysis.summary}</p>
      <div className="ai-meta">
        <span className="ai-meta-item"><strong>Attack type:</strong> {analysis.attack_type}</span>
        <span className="ai-meta-item"><strong>Severity:</strong> {analysis.severity}</span>
      </div>
      <p className="ai-action"><strong>Action:</strong> {analysis.recommended_action}</p>
      <div className="score-bars">
        <ScoreBar label="Attack confidence" value={analysis.confidence} color="#E24B4A" />
        <ScoreBar label="IP diversity" value={analysis.ip_diversity_score} color="#BA7517" />
        <ScoreBar label="Behavior match" value={analysis.behavior_match_score} color="#185FA5" />
      </div>
    </div>
  );
}

function ScoreBar({ label, value, color }) {
  return (
    <div className="score-bar">
      <span className="score-label">{label}</span>
      <div className="score-track" role="meter" aria-valuenow={value} aria-valuemin={0} aria-valuemax={100} aria-label={`${label}: ${value}%`}>
        <div className="score-fill" style={{ width: `${value}%`, background: color }} />
      </div>
      <span className="score-val">{value}%</span>
    </div>
  );
}

// TrafficChart.jsx
import { useEffect, useRef } from "react";

export function TrafficChart({ feed }) {
  const canvasRef = useRef(null);
  const chartRef = useRef(null);
  const dataRef = useRef({ normal: [], attack: [], labels: [] });

  useEffect(() => {
    if (!canvasRef.current) return;
    import("chart.js/auto").then(({ default: Chart }) => {
      if (chartRef.current) chartRef.current.destroy();
      chartRef.current = new Chart(canvasRef.current, {
        type: "line",
        data: {
          labels: dataRef.current.labels,
          datasets: [
            { label: "Normal", data: dataRef.current.normal, borderColor: "#378ADD", backgroundColor: "rgba(55,138,221,.07)", fill: true, tension: 0.4, pointRadius: 0, borderWidth: 1.5 },
            { label: "Attack", data: dataRef.current.attack, borderColor: "#E24B4A", backgroundColor: "rgba(226,75,74,.1)", fill: true, tension: 0.4, pointRadius: 0, borderWidth: 1.5, borderDash: [4, 2] },
          ],
        },
        options: {
          responsive: true, maintainAspectRatio: false, animation: false,
          plugins: { legend: { display: false } },
          scales: {
            x: { display: false },
            y: { beginAtZero: true, ticks: { stepSize: 5, color: "#888780", font: { size: 11 } }, grid: { color: "rgba(136,135,128,.12)" } },
          },
        },
      });
    });
    return () => chartRef.current?.destroy();
  }, []);

  useEffect(() => {
    if (!chartRef.current || !feed.length) return;
    const recent = feed.slice(0, 60);
    const normal = recent.filter(r => r.type === "normal").length;
    const attack = recent.filter(r => r.type === "attack").length;
    const d = dataRef.current;
    d.normal.push(normal); d.attack.push(attack);
    d.labels.push(new Date().toLocaleTimeString("en", { hour12: false }));
    if (d.normal.length > 60) { d.normal.shift(); d.attack.shift(); d.labels.shift(); }
    chartRef.current.update("none");
  }, [feed]);

  return (
    <div className="card" style={{ marginTop: "14px" }}>
      <div className="card-header" style={{ marginBottom: "10px" }}>
        <span className="card-title">Traffic volume — rolling 60s</span>
        <div style={{ display: "flex", gap: "16px" }}>
          <LegendDot color="#378ADD" label="Normal" />
          <LegendDot color="#E24B4A" label="Attack" dashed />
        </div>
      </div>
      <div style={{ position: "relative", height: "150px" }}>
        <canvas ref={canvasRef} role="img" aria-label="Line chart of traffic volume over the last 60 seconds">Traffic volume data.</canvas>
      </div>
    </div>
  );
}

function LegendDot({ color, label, dashed }) {
  return (
    <span style={{ display: "flex", alignItems: "center", gap: 5, fontSize: 12, color: "var(--color-text-secondary)" }}>
      <span style={{ width: 20, height: 2, background: color, borderTop: dashed ? `2px dashed ${color}` : `2px solid ${color}`, display: "inline-block" }} aria-hidden="true" />
      {label}
    </span>
  );
}

// ReportModal.jsx
export function ReportModal({ report, onClose }) {
  if (!report) return null;
  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="AI threat report">
      <div className="modal">
        <div className="modal-header">
          <h2 className="modal-title">AI threat intelligence report</h2>
          <button className="btn-icon" onClick={onClose} aria-label="Close report">✕</button>
        </div>
        <div className="modal-body">
          <div className={`threat-level threat-level--${report.threat_level?.toLowerCase()}`}>
            Threat level: {report.threat_level}
          </div>
          <p className="report-summary">{report.executive_summary}</p>
          <h3 className="report-section-title">Key findings</h3>
          <ul className="report-list">
            {report.key_findings?.map((f, i) => <li key={i}>{f}</li>)}
          </ul>
          <h3 className="report-section-title">Damage prevented</h3>
          <p className="report-text">{report.estimated_damage_prevented}</p>
          <h3 className="report-section-title">Next steps</h3>
          <ol className="report-list">
            {report.next_steps?.map((s, i) => <li key={i}>{s}</li>)}
          </ol>
          <p className="report-timestamp">Generated: {new Date(report.generated_at).toLocaleString()}</p>
        </div>
      </div>
    </div>
  );
}
