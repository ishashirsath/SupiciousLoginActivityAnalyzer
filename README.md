# Suspicious Login Activity Analyzer

A self-contained Python & Flask security analytics service and interactive web dashboard that detects suspicious authentication behavior—including brute-force bursts, post-failure account compromise, credential stuffing / password spraying, impossible travel, risky anonymizer/attack-tool automation, rapid multi-ASN session switching, MFA gaps, and baseline context anomalies.

## Features

- **Multi-Signal Detection Engine**:
  - `brute_force_burst` (+55) & `account_compromise_after_brute_force` (+25 escalation -> 80 critical)
  - `credential_stuffing_spray` (+55, IP-based spray & distributed multi-IP brute force)
  - `impossible_travel` (+75, haversine calculation with explicit coordinates or built-in country/city centroids and simultaneous zero-delta timestamp handling)
  - `risky_network_or_automation` (+50 high-risk Tor/attack tools/paired anonymizer, +30 standalone script UA/anonymizer)
  - `baseline_context_anomaly` (+10 to +30 capped, with false-positive guardrails for single isolated logins or minor benign shifts)
  - `rapid_session_switching_or_mfa_gap` (+50 rapid IP/ASN switching <= 5 min, +30 MFA gap on new country+device)
- **Interactive SOC Showcase UI** at `/` (zero external CDN dependencies, one-click presets, interactive event builder + JSON editor, KPI summary cards, ranked findings with severity badges and risk bars, and built-in API Explorer).
- **Strict Input Validation & Standardized JSON Error Envelopes** via Pydantic v2.

## Quick Start

```bash
cd suspicious_login_activity_analyzer
python run.py
```

The server starts by default at `http://127.0.0.1:8001` (configurable via `--host`, `--port`, or `HOST`/`PORT` environment variables).

## API Endpoints

- `GET /` — Interactive web dashboard
- `GET /health`, `GET /api/health` — Service health status
- `GET /api/schema` — Endpoint catalog, rule definitions, and JSON schema info
- `GET /api/presets` — Curated showcase login datasets
- `POST /api/analyze` — Analyze a batch of login records

## Running Tests

```bash
cd suspicious_login_activity_analyzer
python -m pytest -v
```
