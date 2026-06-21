from flask import Flask, jsonify, request
from flask_cors import CORS
from flask_socketio import SocketIO, emit
import threading
import time
import random
import os
from datetime import datetime
from dotenv import load_dotenv
from detector import BehavioralCorrelationEngine
from ai_analyst import AIAnalyst
from traffic_sim import TrafficSimulator

load_dotenv()

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "resguard-dev-secret")
CORS(app, resources={r"/*": {"origins": "*"}})
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

engine = BehavioralCorrelationEngine()
analyst = AIAnalyst()
simulator = TrafficSimulator()

# ── REST endpoints ──────────────────────────────────────────────

@app.route("/health")
def health():
    return jsonify({"status": "ok", "version": "0.1.0", "engine": "ResGuard Behavioral Correlation Engine"})

@app.route("/ingest", methods=["POST"])
def ingest():
    """Ingest a batch of request logs and run correlation."""
    data = request.get_json()
    requests_batch = data.get("requests", [])
    results = engine.ingest(requests_batch)
    if results["alerts"]:
        for alert in results["alerts"]:
            socketio.emit("alert", alert)
    return jsonify(results)

@app.route("/clusters", methods=["GET"])
def clusters():
    return jsonify(engine.get_clusters())

@app.route("/metrics", methods=["GET"])
def metrics():
    return jsonify(engine.get_metrics())

@app.route("/block", methods=["POST"])
def block():
    data = request.get_json()
    cluster_id = data.get("cluster_id")
    result = engine.block_cluster(cluster_id)
    socketio.emit("cluster_blocked", result)
    return jsonify(result)

@app.route("/analyze", methods=["POST"])
def analyze():
    """Send a detected cluster to the AI analyst for deep analysis."""
    data = request.get_json()
    cluster = data.get("cluster")
    analysis = analyst.analyze_cluster(cluster)
    return jsonify(analysis)

@app.route("/report", methods=["GET"])
def report():
    """Generate a full AI-powered session threat report."""
    report_data = analyst.generate_report(engine.get_metrics(), engine.get_clusters())
    return jsonify(report_data)

@app.route("/simulate/attack", methods=["POST"])
def simulate_attack():
    """Trigger a demo ResProxy credential-stuffing attack."""
    data = request.get_json() or {}
    n_ips = data.get("n_ips", random.randint(18, 28))
    target = data.get("target", "/api/auth/login")
    batch = simulator.generate_resproxy_attack(n_ips, target)
    results = engine.ingest(batch)
    if results["alerts"]:
        for alert in results["alerts"]:
            socketio.emit("alert", alert)
    return jsonify({"simulated": True, "requests": len(batch), "results": results})

@app.route("/simulate/normal", methods=["POST"])
def simulate_normal():
    data = request.get_json() or {}
    n = data.get("n", 20)
    batch = simulator.generate_normal_traffic(n)
    results = engine.ingest(batch)
    return jsonify({"simulated": True, "requests": len(batch), "results": results})

# ── WebSocket ──────────────────────────────────────────────────

@socketio.on("connect")
def on_connect():
    emit("connected", {"msg": "ResGuard engine connected"})

@socketio.on("subscribe_feed")
def on_subscribe():
    """Start pushing live traffic ticks to this client."""
    def push_loop():
        while True:
            batch = simulator.generate_normal_traffic(random.randint(1, 4))
            results = engine.ingest(batch)
            socketio.emit("traffic_tick", {
                "requests": batch,
                "metrics": engine.get_metrics(),
                "alerts": results.get("alerts", [])
            })
            time.sleep(1)
    t = threading.Thread(target=push_loop, daemon=True)
    t.start()

# ── Entry ──────────────────────────────────────────────────────

if __name__ == "__main__":
    print("unMask backend starting on http://localhost:5000")
    socketio.run(app, host="0.0.0.0", port=5000, debug=True, allow_unsafe_werkzeug=True)
