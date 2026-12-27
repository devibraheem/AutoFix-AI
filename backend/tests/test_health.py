from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health_ok():
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert set(body["configured"]) == {"gemini", "supabase", "github"}


def test_health_never_leaks_secrets(monkeypatch):
    from app.config.settings import get_settings

    monkeypatch.setenv("GEMINI_API_KEY", "super-secret-value")
    get_settings.cache_clear()
    r = client.get("/api/health")
    assert "super-secret-value" not in r.text
    assert r.json()["configured"]["gemini"] is True
    get_settings.cache_clear()
