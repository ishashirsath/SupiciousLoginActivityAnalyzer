"""Live end-to-end tests using a real Werkzeug WSGI server and HTTP requests."""

from __future__ import annotations

import threading

import pytest
import requests
from werkzeug.serving import make_server

from analyzer.app import create_app


@pytest.fixture(scope="module")
def live_base_url():
    app = create_app()
    server = make_server("127.0.0.1", 0, app, threaded=True)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def test_live_e2e_dashboard_presets_and_analysis(live_base_url: str) -> None:
    session = requests.Session()
    session.trust_env = False

    resp_home = session.get(f"{live_base_url}/", timeout=5)
    assert resp_home.status_code == 200
    assert "Suspicious Login Activity Analyzer" in resp_home.text

    resp_health = session.get(f"{live_base_url}/health", timeout=5)
    assert resp_health.status_code == 200
    assert resp_health.json()["status"] == "ok"

    resp_presets = session.get(f"{live_base_url}/api/presets", timeout=5)
    assert resp_presets.status_code == 200
    presets = resp_presets.json()["presets"]
    assert len(presets) >= 4

    mixed_payload = presets[0]["payload"]
    resp_analyze = session.post(f"{live_base_url}/api/analyze", json=mixed_payload, timeout=5)
    assert resp_analyze.status_code == 200
    result = resp_analyze.json()
    assert result["summary"]["suspicious_records"] >= 1
    assert len(result["findings"]) >= 1

    benign_preset = next(p for p in presets if p["id"] == "benign_baseline_activity")
    resp_benign = session.post(
        f"{live_base_url}/api/analyze", json=benign_preset["payload"], timeout=5
    )
    assert resp_benign.status_code == 200
    benign_result = resp_benign.json()
    assert benign_result["summary"]["suspicious_records"] == 0
    assert benign_result["findings"] == []

    resp_bad = session.post(f"{live_base_url}/api/analyze", json={"records": []}, timeout=5)
    assert resp_bad.status_code == 422
    assert resp_bad.json()["error"]["code"] == "validation_error"
