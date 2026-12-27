from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_agents_endpoint_lists_seven_with_a1_a2_a3_a4_and_a5_available():
    r = client.get("/api/agents")
    assert r.status_code == 200
    data = {a["agent_id"]: a["status"] for a in r.json()}
    assert len(data) == 7
    avail = ("a1_functional", "a2_hci", "a3_security", "a4_performance", "a5_validation")
    assert all(data[k] == "idle" for k in avail)
    assert all(v == "unavailable" for k, v in data.items() if k not in avail)


def test_cors_allows_dev_origin():
    r = client.get("/api/health", headers={"Origin": "http://localhost:5173"})
    assert r.headers.get("access-control-allow-origin") == "http://localhost:5173"


def test_cors_blocks_unknown_origin():
    r = client.get("/api/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in r.headers
