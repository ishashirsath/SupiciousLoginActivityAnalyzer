"""Flask application factory, routes, and standardized JSON error handling."""

from __future__ import annotations

import json
from typing import Any

from flask import Flask, Response, jsonify, render_template, request
from pydantic import ValidationError
from werkzeug.exceptions import HTTPException

from analyzer.detector import analyze_logins
from analyzer.presets import SHOWCASE_PRESETS
from analyzer.schemas import AnalyzeRequest

SERVICE_SLUG = "suspicious-login-activity-analyzer"
SERVICE_VERSION = "1.0.0"


def _error_response(
    status_code: int,
    code: str,
    message: str,
    details: list[dict[str, str]] | None = None,
) -> tuple[Response, int]:
    payload: dict[str, Any] = {
        "error": {
            "code": code,
            "message": message,
            "details": details or [],
        }
    }
    return jsonify(payload), status_code


def _build_schema_doc() -> dict[str, Any]:
    return {
        "service": SERVICE_SLUG,
        "version": SERVICE_VERSION,
        "endpoints": [
            {
                "method": "GET",
                "path": "/health",
                "summary": "Service liveness check (alias: /api/health)",
            },
            {
                "method": "GET",
                "path": "/api/schema",
                "summary": "Endpoint catalog, detection rules, and request/response schemas",
            },
            {
                "method": "GET",
                "path": "/api/presets",
                "summary": "Curated showcase login scenarios for one-click loading",
            },
            {
                "method": "POST",
                "path": "/api/analyze",
                "summary": "Analyze a batch of login records for suspicious activity",
                "request_fields": {
                    "records": "list[LoginRecord] (required, 1..5000 items)",
                    "user_baselines": "dict[str, UserBaseline] (optional)",
                    "config": {
                        "risk_threshold": "int (default 50, range 1..100)",
                        "brute_force_window_minutes": "int (default 15, range 1..1440)",
                        "brute_force_failure_threshold": "int (default 5, range 2..100)",
                        "impossible_travel_speed_kmh": "float (default 900.0, range 100.0..5000.0)",
                    },
                },
                "sample_request": SHOWCASE_PRESETS[0]["payload"],
            },
        ],
        "detection_rules": [
            {
                "rule_id": "brute_force_burst",
                "weight": 55,
                "severity": "high",
                "description": (
                    "Triggered when a username has >= brute_force_failure_threshold failures "
                    "within brute_force_window_minutes; escalates (+25, total 80 critical) if a "
                    "success immediately follows >= threshold - 1 failures."
                ),
            },
            {
                "rule_id": "credential_stuffing_spray",
                "weight": 55,
                "severity": "high",
                "description": (
                    "Single IP targeting >= 4 distinct usernames within 30 minutes, or >= 4 "
                    "distinct IPs failing against the same username within 30 minutes."
                ),
            },
            {
                "rule_id": "impossible_travel",
                "weight": 75,
                "severity": "critical",
                "description": (
                    "Two logins for the same user within 24 hours > 100 km apart requiring speed "
                    "> impossible_travel_speed_kmh (including zero-delta simultaneous logins)."
                ),
            },
            {
                "rule_id": "risky_network_or_automation",
                "weight": "50 (high) / 30 (medium)",
                "severity": "high / medium",
                "description": (
                    "Tor exit IPs, explicit attack tools (hydra, sqlmap, etc.), or anonymizer ASNs "
                    "paired with automation/failure/no-MFA; standalone script UAs or anonymizer "
                    "ASNs score 30."
                ),
            },
            {
                "rule_id": "baseline_context_anomaly",
                "weight": "10..30 (capped)",
                "severity": "low / medium",
                "description": (
                    "Compares country (+20), device (+15), IP (+10), and UTC hour (+10) against "
                    "user_baselines or >= 2 prior benign logins."
                ),
            },
            {
                "rule_id": "rapid_session_switching_or_mfa_gap",
                "weight": "50 (high) / 30 (medium)",
                "severity": "high / medium",
                "description": (
                    "Successful logins from different IPs/ASNs within <= 5 minutes (+50), or "
                    "successful login without MFA from unseen country+device (+30)."
                ),
            },
        ],
        "severity_scale": {
            "none": "0",
            "low": "1..24",
            "medium": "25..49",
            "high": "50..74",
            "critical": "75..100",
        },
        "schemas": {
            "AnalyzeRequest": AnalyzeRequest.model_json_schema(),
        },
    }


def create_app() -> Flask:
    """Create and configure the Flask application instance."""
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config["JSON_SORT_KEYS"] = False

    @app.get("/")
    def index() -> str:
        return render_template("index.html", version=SERVICE_VERSION)

    @app.get("/health")
    @app.get("/api/health")
    def health() -> tuple[Response, int]:
        return (
            jsonify(
                {
                    "status": "ok",
                    "service": SERVICE_SLUG,
                    "version": SERVICE_VERSION,
                }
            ),
            200,
        )

    @app.get("/api/schema")
    def schema() -> tuple[Response, int]:
        return jsonify(_build_schema_doc()), 200

    @app.get("/api/presets")
    def presets() -> tuple[Response, int]:
        return jsonify({"presets": SHOWCASE_PRESETS}), 200

    @app.post("/api/analyze")
    def analyze() -> tuple[Response, int]:
        if not request.is_json:
            return _error_response(
                400,
                "invalid_json",
                "Request Content-Type must be application/json with a JSON object body.",
            )

        raw_body = request.get_data(as_text=True)
        if not raw_body or not raw_body.strip():
            return _error_response(
                400,
                "invalid_json",
                "Request body must not be empty; expected a JSON object.",
            )

        try:
            payload = json.loads(raw_body)
        except (ValueError, TypeError) as exc:
            return _error_response(
                400,
                "invalid_json",
                f"Malformed JSON payload: {exc}",
            )

        if not isinstance(payload, dict):
            return _error_response(
                400,
                "invalid_json",
                "JSON root must be an object containing 'records'.",
            )

        try:
            parsed = AnalyzeRequest.model_validate(payload)
        except ValidationError as exc:
            details: list[dict[str, str]] = []
            for err in exc.errors():
                loc = ".".join(str(part) for part in err.get("loc", ())) or "body"
                msg = err.get("msg", "Invalid value")
                details.append({"field": loc, "issue": msg})
            return _error_response(
                422,
                "validation_error",
                "Login analysis request failed validation.",
                details=details,
            )

        result = analyze_logins(parsed)
        return jsonify(result.model_dump()), 200

    @app.errorhandler(404)
    def handle_404(_err: HTTPException) -> tuple[Response, int]:
        return _error_response(404, "not_found", f"Endpoint '{request.path}' was not found.")

    @app.errorhandler(405)
    def handle_405(_err: HTTPException) -> tuple[Response, int]:
        return _error_response(
            405,
            "method_not_allowed",
            f"HTTP method '{request.method}' is not allowed for '{request.path}'.",
        )

    @app.errorhandler(Exception)
    def handle_unexpected(err: Exception) -> tuple[Response, int]:
        if isinstance(err, HTTPException):
            return _error_response(
                err.code or 500,
                "http_error",
                err.description or "HTTP error occurred.",
            )
        return _error_response(
            500,
            "internal_error",
            "An unexpected internal server error occurred.",
        )

    return app
