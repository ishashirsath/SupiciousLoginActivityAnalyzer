# Suspicious Login Activity Analyzer

**Multi-Signal Authentication Threat Analytics Service & Interactive SOC Dashboard**

[![Python 3](https://img.shields.io/badge/Python-3-3776AB?style=flat&logo=python&logoColor=white)](https://www.python.org/)
[![Flask 3.0.3](https://img.shields.io/badge/Flask-3.0.3-0F766E?style=flat&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![Pydantic 2.14](https://img.shields.io/badge/Pydantic-2.14.1-E92063?style=flat&logo=pydantic&logoColor=white)](https://docs.pydantic.dev/)
[![NumPy 2.4](https://img.shields.io/badge/NumPy-2.4.4-013243?style=flat&logo=numpy&logoColor=white)](https://numpy.org/)
[![Pytest 8.2](https://img.shields.io/badge/Pytest-8.2.2-0A9EDC?style=flat&logo=pytest&logoColor=white)](https://docs.pytest.org/)
[![Deployment: Local](https://img.shields.io/badge/Deployment-Local-475569?style=flat)](#local-setup)

[Overview](#overview) · [Detection Pipeline](#detection-pipeline) · [Detection Rules](#detection-rules) · [Local Setup](#local-setup) · [Running Tests](#running-tests) · [API Reference](#api-reference)

---

## Overview

Suspicious Login Activity Analyzer is a self-contained Python & Flask security analytics microservice and SOC dashboard (`/`). Given a batch of authentication events (1 to 5,000 records), optional per-user baselines, and tunable thresholds, it validates inputs with Pydantic v2, evaluates six behavioral and network detection signals, and returns ranked findings with standardized JSON error envelopes.

### Key Features

- **Configurable Detection Engine**: Tune `risk_threshold` (`1..100`, default `50`), `brute_force_window_minutes` (`1..1440`, default `15`), `brute_force_failure_threshold` (`2..100`, default `5`), and `impossible_travel_speed_kmh` (`100..5000`, default `900.0`) per request.
- **Geospatial Travel Analysis**: Computes Haversine distances (`analyzer/geo.py`) using explicit coordinates or built-in country/city centroids, including simultaneous zero-delta timestamp detection.
- **Zero-CDN SOC Dashboard (`GET /`)**: Local HTML/CSS/JS interface with curated threat presets, an interactive event builder + JSON editor, KPI summary cards, severity-badged risk bars, and a built-in API Explorer backed by `GET /api/schema`.

---

## Detection Pipeline

```mermaid
flowchart LR
    REQ["POST /api/analyze (records, user_baselines, config)"] --> VAL["Pydantic v2 Validation"]
    VAL --> R1["brute_force_burst"]
    VAL --> R2["credential_stuffing_spray"]
    VAL --> R3["impossible_travel"]
    VAL --> R4["risky_network_or_automation"]
    VAL --> R5["baseline_context_anomaly"]
    VAL --> R6["rapid_session_switching_or_mfa_gap"]
    R1 & R2 & R3 & R4 & R5 & R6 --> OUT["Ranked Findings & Severity Classification"]
```

---

## Detection Rules

| Rule ID | Weight | Severity | Trigger Logic |
| --- | --- | --- | --- |
| `brute_force_burst` | `+55` (`+25` escalation -> `80`) | `high` / `critical` | Username accumulates `>= brute_force_failure_threshold` failures inside `brute_force_window_minutes`; escalates to `80` (`critical`) when a success follows `>= threshold - 1` failures. |
| `credential_stuffing_spray` | `+55` | `high` | Single IP fails across `>= 4` distinct usernames within 30 minutes, or `>= 4` distinct IPs fail against one username within 30 minutes. |
| `impossible_travel` | `+75` | `critical` | Two logins for the same user within 24 hours and `> 100 km` apart requiring travel speed `> impossible_travel_speed_kmh` (including simultaneous logins). |
| `risky_network_or_automation` | `+50` / `+30` | `high` / `medium` | `+50` for Tor exits, attack-tool signatures (`hydra`, `sqlmap`, etc.), or anonymizer ASNs paired with automation/failure/no-MFA; `+30` for standalone script user agents or anonymizer ASNs. |
| `baseline_context_anomaly` | `+10` to `+30` (capped) | `low` / `medium` | Compares country (`+20`), device (`+15`), IP (`+10`), and UTC hour (`+10`) against `user_baselines` or `>= 2` prior benign logins. |
| `rapid_session_switching_or_mfa_gap` | `+50` / `+30` | `high` / `medium` | Successful logins from different IPs/ASNs within `<= 5` minutes (`+50`), or successful login without MFA from an unseen country and device (`+30`). |

### Severity Scale

`none` (`0`) · `low` (`1..24`) · `medium` (`25..49`) · `high` (`50..74`) · `critical` (`75..100`)

---

## Local Setup

```bash
git clone https://github.com/ishashirsath/SupiciousLoginActivityAnalyzer.git
cd SupiciousLoginActivityAnalyzer

python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -r requirements.txt
python run.py
```

By default, the service starts at `http://127.0.0.1:8001`. Override bind host, port, or debug mode with:

```bash
python run.py --host 0.0.0.0 --port 8080 --debug
```

(`HOST` and `PORT` environment variables are also supported.)

---

## Running Tests

```bash
python -m pytest -v
```

The test suite covers API schema/error handling (`tests/test_login_api.py`), detection engine rules and edge cases (`tests/test_login_detector.py`), and live server behavior (`tests/test_login_e2e_live.py`).

---

## API Reference

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/` | Interactive SOC analytics dashboard |
| `GET` | `/health`, `/api/health` | Service liveness and version check |
| `GET` | `/api/schema` | Endpoint catalog, rule definitions, severity scale, and JSON schema |
| `GET` | `/api/presets` | Curated showcase login scenarios for one-click loading |
| `POST` | `/api/analyze` | Analyze 1..5,000 login records (`400` on invalid JSON, `422` on schema validation failure) |

---

## Project Structure

```text
SupiciousLoginActivityAnalyzer/
├── analyzer/
│   ├── __init__.py
│   ├── app.py            # Flask factory, API endpoints, Pydantic validation, JSON error handlers
│   ├── detector.py       # Multi-signal scoring engine
│   ├── geo.py            # Haversine distance and country/city centroids
│   ├── presets.py        # Curated showcase attack & benign scenarios
│   ├── schemas.py        # Pydantic v2 models (LoginRecord, AnalyzeRequest, config, results)
│   ├── static/           # app.js, style.css
│   └── templates/        # index.html
├── tests/
│   ├── conftest.py
│   ├── test_login_api.py
│   ├── test_login_detector.py
│   └── test_login_e2e_live.py
├── requirements.txt
└── run.py
```

---

Maintained by [Isha Shirsath](https://github.com/ishashirsath) · [Repository](https://github.com/ishashirsath/SupiciousLoginActivityAnalyzer)
