"""
ResGuard — AI Analyst

Uses Claude to provide plain-English threat analysis, confidence scoring,
and actionable recommendations for non-technical founders and security teams.
"""

import os
import anthropic
from datetime import datetime


class AIAnalyst:
    def __init__(self):
        api_key = os.getenv("ANTHROPIC_API_KEY")
        self.client = anthropic.Anthropic(api_key=api_key) if api_key else None
        self.model = "claude-sonnet-4-6"

    def analyze_cluster(self, cluster: dict) -> dict:
        """Deep-analyze a detected cluster. Returns plain-English assessment + scores."""
        if not self.client:
            return self._offline_response(cluster)

        prompt = f"""You are ResGuard's AI threat analyst. A behavioral correlation engine just flagged this cluster.

CLUSTER DATA:
- Cluster ID: {cluster.get('id')}
- Endpoint targeted: {cluster.get('endpoint')}
- Unique IPs in attack: {cluster.get('n_ips')}
- Total requests: {cluster.get('n_requests')}
- Time window: {cluster.get('window_seconds')} seconds
- Failure rate: {int(cluster.get('failure_rate', 0) * 100)}%
- Avg requests per IP: {cluster.get('avg_per_ip')}
- Targeted accounts: {cluster.get('targeted_accounts', [])}
- Score: {cluster.get('score')}/100
- Verdict: {cluster.get('verdict')}

Respond ONLY with a JSON object (no markdown, no backticks) with these exact keys:
{{
  "summary": "2-3 sentences in plain English for a non-technical startup founder explaining what happened and the real-world risk",
  "what_happened": "1 sentence: what the attacker did",
  "why_it_matters": "1 sentence: business impact if not stopped",
  "recommended_action": "1 sentence: the single most important thing to do right now",
  "confidence": <integer 0-100>,
  "ip_diversity_score": <integer 0-100>,
  "behavior_match_score": <integer 0-100>,
  "severity": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW",
  "attack_type": "e.g. Credential Stuffing via ResProxy"
}}"""

        try:
            msg = self.client.messages.create(
                model=self.model,
                max_tokens=600,
                messages=[{"role": "user", "content": prompt}]
            )
            import json
            text = msg.content[0].text.strip()
            result = json.loads(text)
            result["analyzed_at"] = datetime.utcnow().isoformat()
            result["cluster_id"] = cluster.get("id")
            return result
        except Exception as e:
            return {**self._offline_response(cluster), "error": str(e)}

    def generate_report(self, metrics: dict, clusters: list) -> dict:
        """Generate a full session threat report."""
        if not self.client:
            return {"report": "AI analysis requires ANTHROPIC_API_KEY.", "metrics": metrics}

        attack_clusters = [c for c in clusters if c.get("verdict") == "ATTACK"]
        prompt = f"""You are ResGuard's AI analyst. Generate a concise threat intelligence report.

SESSION METRICS:
- Total requests analyzed: {metrics.get('total_ingested', 0)}
- Attack clusters detected: {metrics.get('clusters_detected', 0)}
- IPs blocked: {metrics.get('blocked_ips', 0)}
- Session start: {metrics.get('session_start')}

ATTACK CLUSTERS ({len(attack_clusters)} total):
{self._format_clusters(attack_clusters[:5])}

Respond ONLY with a JSON object (no markdown, no backticks):
{{
  "executive_summary": "3 sentences for a CEO/investor: what happened, scale, outcome",
  "threat_level": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW",
  "key_findings": ["finding 1", "finding 2", "finding 3"],
  "estimated_damage_prevented": "plain English estimate of what could have happened",
  "next_steps": ["action 1", "action 2", "action 3"],
  "generated_at": "{datetime.utcnow().isoformat()}"
}}"""

        try:
            msg = self.client.messages.create(
                model=self.model,
                max_tokens=800,
                messages=[{"role": "user", "content": prompt}]
            )
            import json
            return json.loads(msg.content[0].text.strip())
        except Exception as e:
            return {"error": str(e), "metrics": metrics}

    def _format_clusters(self, clusters: list) -> str:
        if not clusters:
            return "None"
        lines = []
        for c in clusters:
            lines.append(
                f"  - {c.get('id')}: {c.get('n_ips')} IPs, "
                f"{c.get('endpoint')}, {c.get('window_seconds')}s window, "
                f"{int(c.get('failure_rate',0)*100)}% failure rate"
            )
        return "\n".join(lines)

    def _offline_response(self, cluster: dict) -> dict:
        return {
            "summary": (
                f"A ResProxy credential-stuffing attack was detected. "
                f"{cluster.get('n_ips')} different residential IP addresses each made "
                f"1-2 login attempts at {cluster.get('endpoint')} within "
                f"{cluster.get('window_seconds')} seconds — a classic botnet pattern "
                f"designed to bypass IP-based rate limits."
            ),
            "what_happened": "Attackers routed credential-stuffing traffic through hijacked home devices to evade IP blacklists.",
            "why_it_matters": "If successful, attackers gain account access; cloud costs spike from the volume.",
            "recommended_action": "Block the detected cluster immediately and enable MFA on targeted accounts.",
            "confidence": cluster.get("score", 75),
            "ip_diversity_score": min(100, cluster.get("n_ips", 10) * 4),
            "behavior_match_score": int(cluster.get("failure_rate", 0.7) * 100),
            "severity": "HIGH",
            "attack_type": "Credential Stuffing via Residential Proxy Network",
            "cluster_id": cluster.get("id"),
            "analyzed_at": datetime.utcnow().isoformat(),
            "offline": True,
        }
