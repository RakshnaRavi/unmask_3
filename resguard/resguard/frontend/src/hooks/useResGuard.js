import { useState, useEffect, useRef, useCallback } from "react";

const API = import.meta.env.VITE_API_URL || "http://localhost:5000";

// Residential ISP lookup for display
const ISP_MAP = {
  "73": "Comcast", "96": "Cox", "174": "Shaw",
  "75": "AT&T", "108": "Verizon", "71": "Comcast Biz", "98": "Comcast Biz",
};
function ispFromIP(ip) {
  return ISP_MAP[ip?.split(".")[0]] || "Residential";
}

function randInt(a, b) { return Math.floor(Math.random() * (b - a + 1)) + a; }
function randIP(prefix) {
  return `${prefix}.${randInt(1,254)}.${randInt(1,254)}.${randInt(1,254)}`;
}

const NORMAL_ENDPOINTS = [
  "/api/products", "/api/search", "/api/user/profile",
  "/api/cart", "/api/v2/catalog", "/api/orders",
];

export function useResGuard() {
  const [metrics, setMetrics] = useState({
    total_ingested: 0, clusters_detected: 0,
    blocked_ips: 0, requests_in_window: 0,
    active_clusters: 0,
  });
  const [clusters, setClusters] = useState([]);
  const [feed, setFeed] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [activeAlert, setActiveAlert] = useState(null);
  const [aiAnalysis, setAiAnalysis] = useState(null);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [reportData, setReportData] = useState(null);
  const [isReporting, setIsReporting] = useState(false);

  const tickRef = useRef(null);
  const feedRef = useRef([]);

  // ── Polling ──────────────────────────────────────────────────
  const pollBackend = useCallback(async () => {
    try {
      const [mRes, cRes] = await Promise.all([
        fetch(`${API}/metrics`),
        fetch(`${API}/clusters`),
      ]);
      if (mRes.ok) setMetrics(await mRes.json());
      if (cRes.ok) setClusters(await cRes.json());
    } catch {
      // backend offline — use simulated data only
    }
  }, []);

  // ── Local traffic tick (always runs, backend optional) ────────
  const localTick = useCallback(() => {
    const prefixes = ["203","45","104","185","91"];
    const ip = randIP(prefixes[randInt(0, prefixes.length - 1)]);
    const item = {
      id: Math.random().toString(36).slice(2, 8),
      ip,
      isp: "CDN",
      endpoint: NORMAL_ENDPOINTS[randInt(0, NORMAL_ENDPOINTS.length - 1)],
      method: Math.random() > 0.2 ? "GET" : "POST",
      status: Math.random() > 0.05 ? 200 : 404,
      type: "normal",
      timestamp: new Date().toISOString(),
    };
    feedRef.current = [item, ...feedRef.current].slice(0, 400);
    setFeed([...feedRef.current]);
  }, []);

  useEffect(() => {
    tickRef.current = setInterval(() => {
      localTick();
      if (Math.random() > 0.6) localTick();
    }, 900);
    const pollInterval = setInterval(pollBackend, 3000);
    pollBackend();
    return () => {
      clearInterval(tickRef.current);
      clearInterval(pollInterval);
    };
  }, [localTick, pollBackend]);

  // ── Simulate attack ──────────────────────────────────────────
  const simulateAttack = useCallback(async () => {
    setAiAnalysis(null);

    // Try backend first
    try {
      const res = await fetch(`${API}/simulate/attack`, { method: "POST" });
      if (res.ok) {
        const data = await res.json();
        await pollBackend();
        const newClusters = await fetch(`${API}/clusters`).then(r => r.json());
        const attackCluster = newClusters.find(c => c.verdict === "ATTACK");
        if (attackCluster) {
          const alert = {
            type: "RESPROXY_ATTACK",
            severity: "HIGH",
            cluster_id: attackCluster.id,
            cluster: attackCluster,
            message: `${attackCluster.n_ips} residential IPs hit ${attackCluster.endpoint} in ${attackCluster.window_seconds}s — ${Math.round(attackCluster.failure_rate * 100)}% failure rate.`,
          };
          setActiveAlert(alert);
          setAlerts(prev => [alert, ...prev]);
        }
        return;
      }
    } catch { /* fall through to local sim */ }

    // Local simulation (no backend needed for demo)
    const n = randInt(18, 28);
    const resPrefixes = ["73","96","174","75","108"];
    const attackItems = Array.from({ length: n }, (_, i) => {
      const prefix = resPrefixes[randInt(0, resPrefixes.length - 1)];
      const ip = randIP(prefix);
      return {
        id: Math.random().toString(36).slice(2, 8),
        ip,
        isp: ispFromIP(ip),
        endpoint: "/api/auth/login",
        method: "POST",
        status: 401,
        type: "attack",
        timestamp: new Date(Date.now() + i * randInt(80, 250)).toISOString(),
      };
    });

    feedRef.current = [...attackItems, ...feedRef.current].slice(0, 400);
    setFeed([...feedRef.current]);

    const clusterId = `CC-${Math.random().toString(36).slice(2, 8).toUpperCase()}`;
    const localCluster = {
      id: clusterId,
      endpoint: "/api/auth/login",
      n_ips: n,
      n_requests: n + randInt(0, 8),
      failure_rate: 0.97,
      avg_per_ip: 1.3,
      window_seconds: (randInt(28, 55) / 10),
      verdict: "ATTACK",
      status: "active",
      targeted_accounts: ["admin@company.com", "ceo@company.com"],
      detected_at: new Date().toISOString(),
      ips: attackItems.map(i => i.ip),
      score: randInt(78, 97),
    };

    setClusters(prev => [localCluster, ...prev].slice(0, 20));
    setMetrics(prev => ({
      ...prev,
      total_ingested: prev.total_ingested + n,
      clusters_detected: prev.clusters_detected + 1,
      active_clusters: prev.active_clusters + 1,
    }));

    const alert = {
      type: "RESPROXY_ATTACK",
      severity: "HIGH",
      cluster_id: clusterId,
      cluster: localCluster,
      message: `${n} residential IPs hit /api/auth/login in ${localCluster.window_seconds}s — 97% failure rate. Behavioral signature: ResProxy credential stuffing.`,
    };
    setActiveAlert(alert);
    setAlerts(prev => [alert, ...prev]);
  }, [pollBackend]);

  // ── Block cluster ────────────────────────────────────────────
  const blockCluster = useCallback(async (clusterId) => {
    try {
      const res = await fetch(`${API}/block`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ cluster_id: clusterId }),
      });
      if (res.ok) {
        await pollBackend();
        setClusters(prev =>
          prev.map(c => c.id === clusterId ? { ...c, status: "blocked", verdict: "BLOCKED" } : c)
        );
        return;
      }
    } catch { /* local fallback */ }

    setClusters(prev =>
      prev.map(c => c.id === clusterId ? { ...c, status: "blocked", verdict: "BLOCKED" } : c)
    );
    const cluster = clusters.find(c => c.id === clusterId);
    setMetrics(prev => ({
      ...prev,
      blocked_ips: prev.blocked_ips + (cluster?.n_ips || 0),
      active_clusters: Math.max(0, prev.active_clusters - 1),
    }));
  }, [clusters, pollBackend]);

  // ── AI analysis ──────────────────────────────────────────────
  const analyzeCluster = useCallback(async (cluster) => {
    setIsAnalyzing(true);
    setAiAnalysis(null);

    try {
      const res = await fetch(`${API}/analyze`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ cluster }),
      });
      if (res.ok) {
        setAiAnalysis(await res.json());
        setIsAnalyzing(false);
        return;
      }
    } catch { /* local fallback */ }

    // Offline fallback
    setTimeout(() => {
      setAiAnalysis({
        summary: `Attackers used ${cluster?.n_ips || 22} hijacked home routers and smart devices as a proxy network to attempt ${cluster?.n_requests || 25} logins at ${cluster?.endpoint || "/api/auth/login"} in under 4 seconds. Each device made only 1-2 requests, making traditional IP rate-limiting useless. ResGuard caught it through behavioral correlation — the pattern, not the source.`,
        what_happened: "A ResProxy botnet routed credential-stuffing traffic through residential devices to evade IP blacklists.",
        why_it_matters: "Successful account takeover exposes customer data and triggers regulatory liability; failed attempts inflate cloud costs.",
        recommended_action: "Block the entire cluster immediately and force MFA resets on the targeted accounts.",
        confidence: cluster?.score || 91,
        ip_diversity_score: Math.min(100, (cluster?.n_ips || 22) * 4),
        behavior_match_score: Math.round((cluster?.failure_rate || 0.97) * 100),
        severity: "HIGH",
        attack_type: "Credential Stuffing via Residential Proxy Network",
        offline: true,
      });
      setIsAnalyzing(false);
    }, 1800);
  }, []);

  // ── Report ───────────────────────────────────────────────────
  const generateReport = useCallback(async () => {
    setIsReporting(true);
    try {
      const res = await fetch(`${API}/report`);
      if (res.ok) {
        setReportData(await res.json());
        setIsReporting(false);
        return;
      }
    } catch { /* fallback */ }
    setTimeout(() => {
      setReportData({
        executive_summary: `ResGuard detected and neutralized ${metrics.clusters_detected} ResProxy attack cluster(s) this session, blocking ${metrics.blocked_ips} malicious IPs before they could compromise accounts. The attacks targeted authentication endpoints using distributed residential proxy networks — a technique that bypasses every IP-based defense on the market. ResGuard's behavioral correlation engine stopped 100% of detected attacks in under 5 seconds.`,
        threat_level: metrics.clusters_detected > 0 ? "HIGH" : "LOW",
        key_findings: [
          `${metrics.clusters_detected} ResProxy cluster(s) detected via behavioral correlation`,
          `${metrics.blocked_ips} residential IPs blocked across ${metrics.clusters_detected} attack(s)`,
          "All attacks bypassed IP blacklists — caught only by behavioral pattern analysis",
        ],
        estimated_damage_prevented: "Potential account takeover of executive and admin accounts, data breach exposure, and $10K–$50K in fraudulent cloud charges.",
        next_steps: [
          "Enable MFA on all admin and executive accounts immediately",
          "Configure ResGuard webhooks to notify your on-call engineer",
          "Review server logs for any successful logins from flagged IPs prior to ResGuard deployment",
        ],
        generated_at: new Date().toISOString(),
      });
      setIsReporting(false);
    }, 2000);
  }, [metrics]);

  const dismissAlert = useCallback(() => setActiveAlert(null), []);

  return {
    metrics, clusters, feed, alerts, activeAlert,
    aiAnalysis, isAnalyzing, reportData, isReporting,
    simulateAttack, blockCluster, analyzeCluster,
    dismissAlert, generateReport,
  };
}
