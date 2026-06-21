"""
ResGuard — Traffic Simulator

Generates realistic normal traffic and ResProxy attack traffic for demos.
The attack generator replicates the exact behavioral signature ResGuard detects:
many unique residential IPs, tight time window, low per-IP volume, high failure rate.
"""

import random
from datetime import datetime, timedelta


RESIDENTIAL_POOLS = [
    "73.{a}.{b}.{c}",   # Comcast
    "96.{a}.{b}.{c}",   # Cox
    "174.{a}.{b}.{c}",  # Shaw
    "75.{a}.{b}.{c}",   # AT&T
    "108.{a}.{b}.{c}",  # Verizon
    "71.{a}.{b}.{c}",   # Comcast
    "98.{a}.{b}.{c}",   # Comcast Business
]

NORMAL_IPS = [
    "203.{a}.{b}.{c}",
    "45.{a}.{b}.{c}",
    "104.{a}.{b}.{c}",
]

NORMAL_ENDPOINTS = [
    "/api/products", "/api/search", "/api/user/profile",
    "/api/cart", "/api/checkout", "/api/v2/catalog",
    "/api/recommendations", "/api/orders",
]

NORMAL_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 Chrome/119.0 Mobile Safari/537.36",
]

ATTACK_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
]

ATTACK_USERNAMES = [
    "admin@company.com", "ceo@company.com",
    "finance@company.com", "ops@company.com",
]

ISP_NAMES = {
    "73": "Comcast", "96": "Cox Communications", "174": "Shaw Communications",
    "75": "AT&T Internet", "108": "Verizon Fios",
    "71": "Comcast Business", "98": "Comcast Business",
}


def _rand_ip(template: str) -> str:
    return template.format(
        a=random.randint(1, 254),
        b=random.randint(1, 254),
        c=random.randint(1, 254),
    )


def _isp_from_ip(ip: str) -> str:
    prefix = ip.split(".")[0]
    return ISP_NAMES.get(prefix, "Unknown ISP")


class TrafficSimulator:
    def generate_normal_traffic(self, count: int = 10) -> list:
        reqs = []
        base = datetime.utcnow()
        for i in range(count):
            template = random.choice(NORMAL_IPS)
            ip = _rand_ip(template)
            reqs.append({
                "ip": ip,
                "isp": "CDN/datacenter",
                "endpoint": random.choice(NORMAL_ENDPOINTS),
                "method": random.choice(["GET", "GET", "GET", "POST"]),
                "status": random.choices([200, 200, 200, 404, 500], weights=[85, 85, 85, 10, 5])[0],
                "user_agent": random.choice(NORMAL_UAS),
                "timestamp": (base + timedelta(milliseconds=i * random.randint(200, 800))).isoformat(),
                "type": "normal",
            })
        return reqs

    def generate_resproxy_attack(
        self,
        n_ips: int = 22,
        target_endpoint: str = "/api/auth/login",
        window_ms: int = 4000,
    ) -> list:
        """
        Generate a realistic ResProxy credential-stuffing attack.
        Key characteristics:
        - Many different residential IPs
        - All hitting the same endpoint
        - Tight time window (default 4 seconds)
        - Low volume per IP (1-2 requests each)
        - Same user agent across different IPs
        - All returning 401
        """
        reqs = []
        base = datetime.utcnow()
        ua = ATTACK_UAS[0]

        used_ips = set()
        for i in range(n_ips):
            template = random.choice(RESIDENTIAL_POOLS)
            ip = _rand_ip(template)
            while ip in used_ips:
                ip = _rand_ip(template)
            used_ips.add(ip)

            n_reqs_this_ip = random.choices([1, 2], weights=[70, 30])[0]
            for j in range(n_reqs_this_ip):
                offset_ms = random.randint(0, window_ms)
                reqs.append({
                    "ip": ip,
                    "isp": _isp_from_ip(ip),
                    "endpoint": target_endpoint,
                    "method": "POST",
                    "status": 401,
                    "user_agent": ua,
                    "username": random.choice(ATTACK_USERNAMES),
                    "timestamp": (base + timedelta(milliseconds=offset_ms + j * 50)).isoformat(),
                    "type": "attack",
                })

        return sorted(reqs, key=lambda r: r["timestamp"])
