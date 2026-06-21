# ResGuard — AI-Powered Behavioral Correlation Engine

> Stop ResProxy attacks that bypass every IP-based defense on the market.

ResGuard detects **Residential Proxy (ResProxy) network attacks** by analyzing behavioral patterns across requests — not by blocking individual IPs. This catches credential stuffing, account takeover, and API abuse that Cloudflare, Akamai, and DataDome miss at the SMB price point.

---

## The Problem

Hackers route attacks through hijacked home devices (routers, smart TVs, streaming sticks) with legitimate residential IPs. Each device makes only 1–2 requests — invisible to rate limiters and IP blacklists. The attack signal only appears when you look at **all the IPs together**.

**Who gets hit:** Startups and small businesses whose cloud infrastructure gets overwhelmed, whose accounts get taken over, and who receive surprise five-figure AWS bills.

**Current solutions cost $10K–$200K/year.** ResGuard targets the $199/month tier.

---

## How It Works

```
Incoming API traffic
        │
        ▼
┌─────────────────────────────┐
│   Behavioral Correlation    │  ← The core algorithm
│   Engine (detector.py)      │
│                             │
│  • Group by endpoint        │
│  • Sliding time windows     │
│  • IP diversity score       │
│  • Failure rate analysis    │
│  • Per-IP volume check      │
│  • UA homogeneity check     │
└─────────┬───────────────────┘
          │
          ▼
    Attack detected?
    ├── YES → Alert + AI analysis → Block cluster
    └── NO  → Pass through
```

The **behavioral signature** of a ResProxy attack:
- ≥8 unique residential IPs in a single endpoint
- All within a tight time window (default: 10 seconds)
- Low per-IP volume (≤3 requests each)
- High failure rate (≥55% 4xx responses)
- Same or homogenous user agents across different IPs

---

## Stack

| Layer | Tech |
|-------|------|
| Detection engine | Python — custom behavioral correlation algorithm |
| AI analyst | Claude (Anthropic API) — plain-English threat reports |
| Backend API | Flask + Flask-SocketIO |
| Frontend | React + Vite |
| Charts | Chart.js |

---

## Quick Start

### Prerequisites
- Python 3.10+
- Node.js 18+
- An [Anthropic API key](https://console.anthropic.com) (optional — works offline without one)

### Backend

```bash
cd backend
pip install -r requirements.txt
cp .env.example .env
# Add your ANTHROPIC_API_KEY to .env
python app.py
```

Backend runs on `http://localhost:5000`

### Frontend

```bash
cd frontend
npm install
npm run dev
```

Dashboard runs on `http://localhost:3000`

---

## API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/health` | Status check |
| `POST` | `/ingest` | Ingest request logs, run correlation |
| `GET` | `/clusters` | List all detected clusters |
| `GET` | `/metrics` | Session metrics |
| `POST` | `/block` | Block a cluster by ID |
| `POST` | `/analyze` | AI deep-analysis of a cluster |
| `GET` | `/report` | Full AI threat intelligence report |
| `POST` | `/simulate/attack` | Trigger a demo attack |
| `POST` | `/simulate/normal` | Generate normal traffic |

### Ingest format

```json
POST /ingest
{
  "requests": [
    {
      "ip": "73.145.22.91",
      "endpoint": "/api/auth/login",
      "method": "POST",
      "status": 401,
      "user_agent": "Mozilla/5.0 ...",
      "timestamp": "2024-01-15T14:23:01.123Z"
    }
  ]
}
```

### Integrate in 3 lines (Python)

```python
import requests, json

def resguard_check(request_batch):
    r = requests.post("https://your-resguard-instance/ingest",
                      json={"requests": request_batch})
    return r.json()  # {"ingested": N, "alerts": [...], "clusters": [...]}
```

---

## Detection Tuning

Edit constants in `backend/detector.py`:

```python
WINDOW_SECONDS = 10          # sliding window size
MIN_IPS_FOR_CLUSTER = 8      # minimum unique IPs to flag
FAILURE_RATE_THRESHOLD = 0.55  # >55% 4xx = suspicious
MAX_REQUESTS_PER_IP = 3      # ResProxy hallmark: very low per-IP volume
```

---

## Demo

1. Start both backend and frontend
2. Open `http://localhost:3000`
3. Click **⚡ Simulate Attack** — watch a 20+ IP cluster get detected in real time
4. Click **AI deep analysis** — Claude explains the attack in plain English
5. Click **Block cluster** — all IPs blocked in one action
6. Click **AI Report** — full executive threat intelligence report

---

## Roadmap

- [ ] Webhook alerts (Slack, PagerDuty, email)
- [ ] NGINX / Cloudflare Worker middleware plugin
- [ ] Historical attack database and trend analysis
- [ ] Multi-tenant SaaS with per-customer dashboards
- [ ] Browser fingerprinting layer
- [ ] Anomaly scoring with ML baseline

---

## License

MIT — see `LICENSE`

---

## Contact

Built at Cipher City Cybersecurity Hackathon.
