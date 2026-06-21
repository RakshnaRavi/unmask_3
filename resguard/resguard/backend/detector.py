"""
ResGuard — Behavioral Correlation Engine

Core algorithm: detect ResProxy attacks by correlating requests across IPs
rather than blocking individual IPs. The signature of a ResProxy attack is:
  - N distinct residential IPs
  - Same endpoint, same action
  - Tight time window (< WINDOW_SECONDS)
  - Low per-IP volume (1-2 requests each)
  - High failure rate (>60% 4xx)
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
import time
import uuid


WINDOW_SECONDS = 10        # sliding window size
MIN_IPS_FOR_CLUSTER = 8   # minimum unique IPs to flag a cluster
FAILURE_RATE_THRESHOLD = 0.55  # >55% 4xx = suspicious
MAX_REQUESTS_PER_IP = 3   # ResProxy hallmark: very low per-IP volume


class BehavioralCorrelationEngine:
    def __init__(self):
        self._requests = []          # rolling log
        self._clusters = {}          # cluster_id -> cluster dict
        self._blocked_ips = set()
        self._metrics = {
            "total_ingested": 0,
            "total_blocked": 0,
            "clusters_detected": 0,
            "session_start": datetime.utcnow().isoformat(),
        }

    # ── Public API ─────────────────────────────────────────────

    def ingest(self, requests: list) -> dict:
        """Ingest a batch of request dicts, run correlation, return alerts."""
        now = datetime.utcnow()
        alerts = []

        for req in requests:
            req.setdefault("timestamp", now.isoformat())
            req.setdefault("id", str(uuid.uuid4())[:8])
            self._requests.append(req)
            self._metrics["total_ingested"] += 1

        self._prune_old_requests()
        new_clusters = self._correlate()

        for cluster in new_clusters:
            cid = cluster["id"]
            if cid not in self._clusters:
                self._clusters[cid] = cluster
                self._metrics["clusters_detected"] += 1
                if cluster["verdict"] == "ATTACK":
                    alerts.append(self._build_alert(cluster))

        return {"ingested": len(requests), "alerts": alerts, "clusters": new_clusters}

    def get_clusters(self) -> list:
        return sorted(self._clusters.values(), key=lambda c: c["detected_at"], reverse=True)

    def get_metrics(self) -> dict:
        return {
            **self._metrics,
            "active_clusters": len([c for c in self._clusters.values() if c["status"] == "active"]),
            "blocked_ips": len(self._blocked_ips),
            "requests_in_window": len(self._requests),
        }

    def block_cluster(self, cluster_id: str) -> dict:
        cluster = self._clusters.get(cluster_id)
        if not cluster:
            return {"error": "Cluster not found"}
        for ip in cluster.get("ips", []):
            self._blocked_ips.add(ip)
        cluster["status"] = "blocked"
        self._metrics["total_blocked"] += len(cluster.get("ips", []))
        return {"blocked": True, "cluster_id": cluster_id, "ips_blocked": len(cluster.get("ips", []))}

    # ── Internal ───────────────────────────────────────────────

    def _prune_old_requests(self):
        cutoff = (datetime.utcnow() - timedelta(seconds=WINDOW_SECONDS * 6)).isoformat()
        self._requests = [r for r in self._requests if r.get("timestamp", "") > cutoff]

    def _correlate(self) -> list:
        """
        Group requests by endpoint within sliding windows.
        Flag windows where behavioral fingerprint matches ResProxy pattern.
        """
        endpoint_buckets = defaultdict(list)
        for req in self._requests:
            endpoint_buckets[req.get("endpoint", "/")].append(req)

        new_clusters = []
        for endpoint, reqs in endpoint_buckets.items():
            windows = self._sliding_windows(reqs)
            for window_reqs in windows:
                cluster = self._score_window(endpoint, window_reqs)
                if cluster:
                    # avoid duplicate clusters for same window
                    fingerprint = f"{endpoint}:{cluster['window_start'][:16]}"
                    already = any(
                        c.get("fingerprint") == fingerprint
                        for c in self._clusters.values()
                    )
                    if not already:
                        cluster["fingerprint"] = fingerprint
                        new_clusters.append(cluster)

        return new_clusters

    def _sliding_windows(self, reqs: list) -> list:
        """Return groups of requests within WINDOW_SECONDS of each other."""
        if not reqs:
            return []
        sorted_reqs = sorted(reqs, key=lambda r: r.get("timestamp", ""))
        windows, current = [], [sorted_reqs[0]]
        for req in sorted_reqs[1:]:
            try:
                t0 = datetime.fromisoformat(current[0]["timestamp"].replace("Z",""))
                t1 = datetime.fromisoformat(req["timestamp"].replace("Z",""))
                if (t1 - t0).total_seconds() <= WINDOW_SECONDS:
                    current.append(req)
                else:
                    if len(current) >= MIN_IPS_FOR_CLUSTER:
                        windows.append(current)
                    current = [req]
            except Exception:
                current.append(req)
        if len(current) >= MIN_IPS_FOR_CLUSTER:
            windows.append(current)
        return windows

    def _score_window(self, endpoint: str, reqs: list) -> dict | None:
        """
        Score a window of requests. Return a cluster dict if it's suspicious.
        The behavioral signature of a ResProxy attack:
          1. Many distinct IPs (high IP diversity)
          2. Low per-IP request count
          3. High failure rate (401/403/429)
          4. Tight time window
          5. Same or similar user agents across different IPs
        """
        unique_ips = list({r.get("ip") for r in reqs})
        n_unique = len(unique_ips)
        if n_unique < MIN_IPS_FOR_CLUSTER:
            return None

        # Per-IP volume check
        ip_counts = defaultdict(int)
        for r in reqs:
            ip_counts[r.get("ip")] += 1
        avg_per_ip = sum(ip_counts.values()) / len(ip_counts)
        low_per_ip = avg_per_ip <= MAX_REQUESTS_PER_IP

        # Failure rate
        failures = sum(1 for r in reqs if r.get("status", 200) in (401, 403, 429, 400))
        failure_rate = failures / len(reqs)
        high_failure = failure_rate >= FAILURE_RATE_THRESHOLD

        # User-agent homogeneity (same UA across different IPs = bot)
        uas = [r.get("user_agent", "") for r in reqs]
        unique_uas = len(set(uas))
        ua_homogenous = unique_uas <= max(2, n_unique * 0.2)

        # Time compression: all these IPs in how many seconds?
        try:
            times = sorted([datetime.fromisoformat(r["timestamp"].replace("Z","")) for r in reqs])
            window_sec = (times[-1] - times[0]).total_seconds()
        except Exception:
            window_sec = WINDOW_SECONDS

        # Scoring
        score = 0
        if n_unique >= 15: score += 40
        elif n_unique >= 8: score += 20
        if low_per_ip: score += 25
        if high_failure: score += 25
        if ua_homogenous: score += 10

        if score < 40:
            return None

        verdict = "ATTACK" if score >= 65 else "SUSPICIOUS"

        # Targeted accounts (from POST bodies if present)
        targets = list({r.get("username", "") for r in reqs if r.get("username")})

        return {
            "id": f"CC-{str(uuid.uuid4())[:6].upper()}",
            "endpoint": endpoint,
            "ips": unique_ips,
            "n_ips": n_unique,
            "n_requests": len(reqs),
            "failure_rate": round(failure_rate, 2),
            "avg_per_ip": round(avg_per_ip, 2),
            "window_seconds": round(window_sec, 1),
            "window_start": reqs[0].get("timestamp", ""),
            "score": score,
            "verdict": verdict,
            "status": "active",
            "targeted_accounts": targets,
            "detected_at": datetime.utcnow().isoformat(),
        }

    def _build_alert(self, cluster: dict) -> dict:
        return {
            "type": "RESPROXY_ATTACK",
            "severity": "HIGH",
            "cluster_id": cluster["id"],
            "message": (
                f"{cluster['n_ips']} residential IPs hit {cluster['endpoint']} "
                f"in {cluster['window_seconds']}s — "
                f"{int(cluster['failure_rate']*100)}% failure rate. "
                f"Behavioral signature: ResProxy credential stuffing."
            ),
            "cluster": cluster,
            "timestamp": datetime.utcnow().isoformat(),
        }
