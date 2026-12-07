"""Backend API + Level-2 LLM tests against a real uvicorn server and a local mock LLM HTTP server (no network, no keys)."""
import json, os, pathlib, subprocess, sys, tempfile, threading, time, urllib.request, urllib.error, socket
from http.server import BaseHTTPRequestHandler, HTTPServer
import pytest
ROOT = pathlib.Path(__file__).resolve().parent.parent
ELEC = "MSEDCL ALERT: Your electricity connection will be disconnected tonight 9:30 PM due to unpaid bill Rs.3,420. Pay immediately to billdesk.mseb01@okaxis or call +91 90000 11001. Update: http://msedcl-bill-update.xyz/pay-now"

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

class Mock(BaseHTTPRequestHandler):
    reply = {}
    def do_POST(self):
        n = int(self.headers.get("content-length", 0)); self.rfile.read(n)
        out = json.dumps({"content": [{"type": "text", "text": json.dumps(Mock.reply)}]}).encode() if self.path.endswith("/v1/messages") else json.dumps({"choices": [{"message": {"content": json.dumps(Mock.reply)}}]}).encode()
        self.send_response(200); self.send_header("content-type", "application/json"); self.end_headers(); self.wfile.write(out)
    def log_message(self, *a): pass

def start(env_extra):
    port = free_port(); d = tempfile.mkdtemp(); env = {**os.environ, "SENTINEL_DB": os.path.join(d, "t.db"), "PYTHONPATH": str(ROOT), **env_extra}
    for k in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY"):
        if k not in env_extra: env.pop(k, None)
    p = subprocess.Popen([sys.executable, "-m", "uvicorn", "server.app:app", "--port", str(port), "--log-level", "warning"], cwd=ROOT, env=env)
    for _ in range(60):
        try: urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=1); break
        except Exception: time.sleep(0.2)
    else: p.kill(); raise RuntimeError("server did not start")
    return p, f"http://127.0.0.1:{port}"

def call(base, path, method="GET", data=None, raw=None):
    req = urllib.request.Request(base + path, method=method, data=raw if raw is not None else (json.dumps(data).encode() if data is not None else None), headers={"content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r: return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read() or b"{}")

@pytest.fixture(scope="module")
def plain():
    p, b = start({}); yield b; p.kill()

@pytest.fixture(scope="module")
def mocked():
    srv = HTTPServer(("127.0.0.1", 0), Mock); threading.Thread(target=srv.serve_forever, daemon=True).start()
    p, b = start({"ANTHROPIC_API_KEY": "test-key", "LLM_BASE_URL": f"http://127.0.0.1:{srv.server_port}", "LLM_MODEL": "mock-model"}); yield b; p.kill(); srv.shutdown()

def test_health_unconfigured(plain):
    s, h = call(plain, "/api/health"); assert s == 200 and h["ok"] and h["llm"]["configured"] is False and h["incidents"] >= 8

def test_analyze_matches_electricity(plain):
    s, r = call(plain, "/api/analyze", "POST", {"text": ELEC}); assert s == 200
    assert r["score"]["severity"] == "HIGH" and r["category"]["id"] == "electricity" and any("UPI handle appeared in 3 previous electricity scam reports" in w for w in r["matchWarnings"])

def test_analyze_validation(plain):
    assert call(plain, "/api/analyze", "POST", {"text": ""})[0] == 422
    assert call(plain, "/api/analyze", "POST", raw=b"{not json")[0] == 400

def test_save_history_and_analyst_incident_feeds_matches(plain):
    msg = "URGENT pay Rs 500 fee to refundcell77@oksbi now or your parcel is cancelled, call 9876501234"
    s, a = call(plain, "/api/analyze", "POST", {"text": msg, "save": True}); assert s == 200
    assert any(h["id"] == a["id"] for h in call(plain, "/api/history")[1])
    assert call(plain, "/api/incidents", "POST", {"message": msg})[0] == 201
    s, b = call(plain, "/api/analyze", "POST", {"text": "Send money to refundcell77@oksbi immediately"}); assert any("UPI handle" in w for w in b["matchWarnings"])
    assert call(plain, "/api/history/" + a["id"], "DELETE")[1]["deleted"] == 1

def test_llm_not_configured_is_honest(plain):
    s, r = call(plain, "/api/llm/enrich", "POST", {"text": ELEC}); assert s == 503 and "not configured" in r["detail"]

def test_llm_validation_blocks_hallucination_and_overrides(mocked):
    Mock.reply = {"contextual_entities": [{"type": "upi", "value": "fake.id@oksbi", "reason": "x"}, {"type": "upi", "value": "billdesk.mseb01@okaxis", "reason": "dup"}, {"type": "org", "value": "electricity department", "reason": "ctx"}],
                  "ambiguous_resolutions": [{"raw": "not in text", "interpretation": "x", "confidence": 0.9}], "suggested_category": "electricity", "contextual_risks": ["Threatens disconnection tonight"], "rationale": "Utility threat."}
    s, r = call(mocked, "/api/llm/enrich", "POST", {"text": ELEC}); assert s == 200 and r["model"] == "mock-model" and r["provider"] == "anthropic"
    assert [e["value"] for e in r["contextual_entities"]] == []  or all(e["verbatim"] for e in r["contextual_entities"])
    why = {x["value"]: x["why"] for x in r["rejected"]}
    assert "fake.id@oksbi" in why and "verbatim" in why["fake.id@oksbi"]
    assert "billdesk.mseb01@okaxis" in why and "not overridden" in why["billdesk.mseb01@okaxis"]
    assert r["category_agrees"] is True and r["contextual_risks"] and "not found" in why["not in text"]

def test_llm_bad_json_returns_502(mocked):
    Mock.reply = "garbage"
    # reply is JSON-encoded string -> not an object
    s, r = call(mocked, "/api/llm/enrich", "POST", {"text": ELEC}); assert s == 502
