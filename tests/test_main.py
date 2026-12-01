import pytest
from fastapi.testclient import TestClient

from app import main
from app.engines.heuristic_engine import HeuristicEngine
from app.orchestrator import Orchestrator


@pytest.fixture()
def client(monkeypatch):
    # Offline-safe: heuristic engine only, fresh history per test.
    monkeypatch.setattr(main, "orchestrator", Orchestrator([HeuristicEngine()]))
    main._history.clear()
    return TestClient(main.app)


def test_root_serves_dashboard(client):
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "FakeSite" in response.text
    assert "/static/css/style.css" in response.text and "/static/js/dashboard.js" in response.text
    assert "default-src 'self'" in response.headers["content-security-policy"]


def test_static_assets_are_served(client):
    assert client.get("/static/css/style.css").status_code == 200
    assert client.get("/static/js/dashboard.js").status_code == 200


def test_index_has_required_dashboard_elements(client):
    html = client.get("/").text
    for element_id in ("scan-form", "url-input", "scan-btn", "summary", "score-value",
                       "verdict-badge", "ratio-text", "engine-grid", "history-list"):
        assert f'id="{element_id}"' in html


def test_scan_returns_shape_the_ui_expects(client):
    body = client.post("/api/scan", json={"url": "https://paypa1.com/"}).json()
    for key in ("overall_score", "verdict", "flagged_engines", "total_engines",
                "detection_ratio", "engine_results", "normalized_url", "id", "created_at"):
        assert key in body
    assert body["detection_ratio"] == "1 / 1"
    assert body["verdict"] in ("Safe", "Suspicious", "High Risk")


def test_scan_rejects_invalid_url_with_readable_error(client):
    response = client.post("/api/scan", json={"url": "javascript:alert(1)"})
    assert response.status_code == 400
    assert isinstance(response.json()["detail"], str)


def test_history_lists_recent_scans_newest_first(client):
    client.post("/api/scan", json={"url": "https://example.com"})
    client.post("/api/scan", json={"url": "https://paypa1.com"})
    items = client.get("/api/history").json()
    assert [i["normalized_url"] for i in items] == ["https://paypa1.com/", "https://example.com/"]
    assert client.get("/api/history?limit=1").json()[0]["normalized_url"] == "https://paypa1.com/"
