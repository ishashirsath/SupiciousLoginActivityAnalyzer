"""API contract and error-handling tests via Flask test_client."""

from __future__ import annotations

import pytest

from analyzer.app import create_app


@pytest.fixture()
def client():
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c


def test_dashboard_and_health_and_meta_endpoints(client) -> None:
    resp_home = client.get("/")
    assert resp_home.status_code == 200
    assert "text/html" in resp_home.content_type
    body = resp_home.get_data(as_text=True)
    assert "Suspicious Login Activity Analyzer" in body
    assert "https://" not in body and "http://" not in body

    for path in ("/health", "/api/health"):
        resp = client.get(path)
        assert resp.status_code == 200
        data = resp.get_json()
        assert data == {
            "status": "ok",
            "service": "suspicious-login-activity-analyzer",
            "version": "1.0.0",
        }

    resp_schema = client.get("/api/schema")
    assert resp_schema.status_code == 200
    schema_data = resp_schema.get_json()
    assert "endpoints" in schema_data
    assert "detection_rules" in schema_data
    assert len(schema_data["detection_rules"]) == 6

    resp_presets = client.get("/api/presets")
    assert resp_presets.status_code == 200
    presets_data = resp_presets.get_json()
    assert len(presets_data["presets"]) >= 4


def test_analyze_success_mixed_payload(client) -> None:
    resp_presets = client.get("/api/presets")
    mixed = resp_presets.get_json()["presets"][0]["payload"]

    resp = client.post("/api/analyze", json=mixed)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["summary"]["total_records"] == len(mixed["records"])
    assert data["summary"]["suspicious_records"] >= 1
    assert data["summary"]["benign_records"] >= 1
    assert len(data["findings"]) >= 1
    assert data["findings"][0]["finding_id"] == "FND-001"


@pytest.mark.parametrize(
    "payload,expected_field",
    [
        ({"records": []}, "records"),
        (
            {
                "records": [
                    {
                        "username": "   ",
                        "timestamp": "2026-12-13T10:00:00Z",
                        "ip_address": "198.51.100.1",
                        "status": "success",
                    }
                ]
            },
            "username",
        ),
        (
            {
                "records": [
                    {
                        "username": "alice",
                        "timestamp": "2026-12-13T10:00:00Z",
                        "ip_address": "999.999.1.1",
                        "status": "success",
                    }
                ]
            },
            "ip_address",
        ),
        (
            {
                "records": [
                    {
                        "username": "alice",
                        "timestamp": "not-a-timestamp",
                        "ip_address": "198.51.100.1",
                        "status": "success",
                    }
                ]
            },
            "timestamp",
        ),
        (
            {
                "records": [
                    {
                        "username": "alice",
                        "timestamp": "0001-01-01T00:00:00+02:00",
                        "ip_address": "198.51.100.1",
                        "status": "success",
                    }
                ]
            },
            "timestamp",
        ),
        (
            {
                "records": [
                    {
                        "username": "alice",
                        "timestamp": "9999-12-31T23:59:59-02:00",
                        "ip_address": "198.51.100.1",
                        "status": "success",
                    }
                ]
            },
            "timestamp",
        ),
        (
            {
                "records": [
                    {
                        "username": "alice",
                        "timestamp": "2026-12-13T10:00:00Z",
                        "ip_address": "198.51.100.1",
                        "status": "success",
                        "latitude": 40.7128,
                    }
                ]
            },
            "records",
        ),
        (
            {
                "records": [
                    {
                        "username": "alice",
                        "timestamp": "2026-12-13T10:00:00Z",
                        "ip_address": "198.51.100.1",
                        "status": "success",
                        "longitude": -74.0060,
                    }
                ]
            },
            "records",
        ),
        (
            {
                "records": [
                    {
                        "username": "alice",
                        "timestamp": "2026-12-13T10:00:00Z",
                        "ip_address": "198.51.100.1",
                        "status": "pending",
                    }
                ]
            },
            "status",
        ),
        (
            {
                "records": [
                    {
                        "username": "alice",
                        "timestamp": "2026-12-13T10:00:00Z",
                        "ip_address": "198.51.100.1",
                        "status": "success",
                    }
                ],
                "config": {"risk_threshold": 0},
            },
            "risk_threshold",
        ),
    ],
)
def test_analyze_validation_errors_return_422_envelope(client, payload, expected_field) -> None:
    resp = client.post("/api/analyze", json=payload)
    assert resp.status_code == 422
    data = resp.get_json()
    assert data["error"]["code"] == "validation_error"
    assert isinstance(data["error"]["details"], list)
    assert any(expected_field in d["field"] for d in data["error"]["details"])


def test_analyze_bad_json_and_http_error_envelopes(client) -> None:
    r1 = client.post("/api/analyze", data="{bad json", content_type="application/json")
    assert r1.status_code == 400
    assert r1.get_json()["error"]["code"] == "invalid_json"

    r2 = client.post("/api/analyze", data="username=alice", content_type="text/plain")
    assert r2.status_code == 400
    assert r2.get_json()["error"]["code"] == "invalid_json"

    r3 = client.post("/api/analyze", json=[1, 2, 3])
    assert r3.status_code == 400
    assert r3.get_json()["error"]["code"] == "invalid_json"

    r4 = client.post("/api/analyze", data="", content_type="application/json")
    assert r4.status_code == 400
    assert r4.get_json()["error"]["code"] == "invalid_json"

    r5 = client.get("/api/nonexistent")
    assert r5.status_code == 404
    assert r5.get_json()["error"]["code"] == "not_found"

    r6 = client.get("/api/analyze")
    assert r6.status_code == 405
    assert r6.get_json()["error"]["code"] == "method_not_allowed"
