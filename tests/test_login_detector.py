"""Unit tests for the suspicious login detection rules, scoring, guardrails, and scale."""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

import pytest

from analyzer.detector import analyze_logins, score_to_severity
from analyzer.presets import SHOWCASE_PRESETS
from analyzer.schemas import AnalyzeRequest


def test_severity_mapping_boundaries() -> None:
    assert score_to_severity(0) == "none"
    assert score_to_severity(1) == "low"
    assert score_to_severity(24) == "low"
    assert score_to_severity(25) == "medium"
    assert score_to_severity(49) == "medium"
    assert score_to_severity(50) == "high"
    assert score_to_severity(74) == "high"
    assert score_to_severity(75) == "critical"
    assert score_to_severity(100) == "critical"


def test_brute_force_burst_and_post_failure_compromise() -> None:
    payload = {
        "records": [
            {
                "username": "alice@corp.com",
                "timestamp": f"2026-12-13T02:0{i}:00Z",
                "ip_address": "198.51.100.200",
                "status": "failure",
            }
            for i in range(5)
        ]
        + [
            {
                "username": "alice@corp.com",
                "timestamp": "2026-12-13T02:06:00Z",
                "ip_address": "198.51.100.200",
                "status": "success",
            }
        ]
    }
    res = analyze_logins(AnalyzeRequest.model_validate(payload))
    assert res.summary.suspicious_records == 6
    assert res.records[-1].risk_score == 80
    assert res.records[-1].severity == "critical"
    assert res.records[-1].is_suspicious is True
    sig_ids = {s.rule_id for s in res.records[-1].signals}
    assert {"brute_force_burst", "account_compromise_after_brute_force"} <= sig_ids
    assert len(res.findings) == 1
    assert res.findings[0].finding_id == "FND-001"
    assert res.findings[0].severity == "critical"
    assert res.findings[0].risk_score == 80


def test_credential_stuffing_ip_spray_and_distributed_brute_force() -> None:
    spray_payload = {
        "records": [
            {
                "username": f"user{i}@corp.com",
                "timestamp": f"2026-12-13T03:0{i}:00Z",
                "ip_address": "203.0.113.99",
                "status": "failure",
            }
            for i in range(4)
        ]
    }
    res_spray = analyze_logins(AnalyzeRequest.model_validate(spray_payload))
    assert res_spray.summary.suspicious_records == 4
    assert all(r.risk_score >= 55 and r.severity == "high" for r in res_spray.records)
    assert len(res_spray.findings) == 1
    assert res_spray.findings[0].rule_id == "credential_stuffing_spray"
    assert res_spray.findings[0].ip_addresses == ["203.0.113.99"]

    dist_payload = {
        "records": [
            {
                "username": "target@corp.com",
                "timestamp": f"2026-12-13T03:1{i}:00Z",
                "ip_address": f"198.51.100.{10 + i}",
                "status": "failure",
            }
            for i in range(4)
        ]
    }
    res_dist = analyze_logins(AnalyzeRequest.model_validate(dist_payload))
    assert res_dist.summary.suspicious_records == 4
    assert len(res_dist.findings) == 1
    assert res_dist.findings[0].rule_id == "credential_stuffing_spray"
    assert len(res_dist.findings[0].ip_addresses) == 4


def test_impossible_travel_explicit_and_centroid() -> None:
    payload = {
        "records": [
            {
                "username": "bob@corp.com",
                "timestamp": "2026-12-13T10:00:00Z",
                "ip_address": "198.51.100.10",
                "status": "success",
                "country": "US",
                "city": "New York",
            },
            {
                "username": "bob@corp.com",
                "timestamp": "2026-12-13T10:30:00Z",
                "ip_address": "203.0.113.70",
                "status": "success",
                "latitude": 35.6762,
                "longitude": 139.6503,
                "country": "JP",
                "city": "Tokyo",
            },
        ]
    }
    res = analyze_logins(AnalyzeRequest.model_validate(payload))
    assert res.records[0].is_suspicious is False
    assert res.records[1].is_suspicious is True
    assert res.records[1].risk_score >= 75
    assert res.records[1].severity == "critical"
    travel_sig = next(s for s in res.records[1].signals if s.rule_id == "impossible_travel")
    assert travel_sig.evidence["speed_kmh"] > 900.0
    assert travel_sig.evidence["simultaneous_locations"] is False


def test_impossible_travel_zero_delta_simultaneous_timestamps() -> None:
    payload = {
        "records": [
            {
                "username": "eve@corp.com",
                "timestamp": "2026-12-13T12:00:00Z",
                "ip_address": "198.51.100.11",
                "status": "success",
                "country": "US",
                "city": "New York",
            },
            {
                "username": "eve@corp.com",
                "timestamp": "2026-12-13T12:00:00Z",
                "ip_address": "203.0.113.88",
                "status": "success",
                "country": "RU",
                "city": "Moscow",
            },
        ]
    }
    res = analyze_logins(AnalyzeRequest.model_validate(payload))
    flagged = [r for r in res.records if r.is_suspicious]
    assert len(flagged) == 1
    assert flagged[0].risk_score >= 75
    assert flagged[0].severity == "critical"
    travel_sig = next(s for s in flagged[0].signals if s.rule_id == "impossible_travel")
    assert travel_sig.evidence["speed_kmh"] is None
    assert travel_sig.evidence["simultaneous_locations"] is True
    serialized = json.dumps(res.model_dump(), allow_nan=False)
    assert "simultaneous_locations" in serialized


def test_risky_network_and_automation_tiers() -> None:
    high_payload = {
        "records": [
            {
                "username": "dan@corp.com",
                "timestamp": "2026-12-13T08:00:00Z",
                "ip_address": "185.220.101.42",
                "status": "failure",
                "user_agent": "hydra/9.5",
                "asn": "AS9009 M247",
            }
        ]
    }
    res_high = analyze_logins(AnalyzeRequest.model_validate(high_payload))
    assert res_high.records[0].is_suspicious is True
    assert res_high.records[0].risk_score == 50
    assert res_high.records[0].severity == "high"

    mod_payload = {
        "records": [
            {
                "username": "dan@corp.com",
                "timestamp": "2026-12-13T08:05:00Z",
                "ip_address": "198.51.100.33",
                "status": "success",
                "user_agent": "curl/8.5.0",
                "mfa_used": True,
            }
        ]
    }
    res_mod = analyze_logins(AnalyzeRequest.model_validate(mod_payload))
    assert res_mod.records[0].risk_score == 30
    assert res_mod.records[0].severity == "medium"
    assert res_mod.records[0].is_suspicious is False


def test_rapid_session_switching_and_mfa_gap() -> None:
    switch_payload = {
        "records": [
            {
                "username": "zoe@corp.com",
                "timestamp": "2026-12-13T11:00:00Z",
                "ip_address": "198.51.100.12",
                "status": "success",
                "country": "US",
                "city": "New York",
                "asn": "AS7018 AT&T",
            },
            {
                "username": "zoe@corp.com",
                "timestamp": "2026-12-13T11:03:00Z",
                "ip_address": "198.51.100.99",
                "status": "success",
                "country": "US",
                "city": "New York",
                "asn": "AS15169 Google",
            },
        ]
    }
    res_switch = analyze_logins(AnalyzeRequest.model_validate(switch_payload))
    assert res_switch.records[1].is_suspicious is True
    assert res_switch.records[1].risk_score >= 50
    assert res_switch.records[1].severity == "high"

    mfa_gap_payload = {
        "user_baselines": {
            "zoe@corp.com": {
                "known_ips": ["198.51.100.12"],
                "known_countries": ["US"],
                "known_devices": ["macbook-zoe"],
            }
        },
        "records": [
            {
                "username": "zoe@corp.com",
                "timestamp": "2026-12-13T11:10:00Z",
                "ip_address": "203.0.113.250",
                "status": "success",
                "country": "BR",
                "device_id": "unknown-android",
                "mfa_used": False,
            }
        ],
    }
    res_mfa = analyze_logins(AnalyzeRequest.model_validate(mfa_gap_payload))
    assert res_mfa.records[0].is_suspicious is True
    assert res_mfa.records[0].risk_score == 60
    assert res_mfa.records[0].severity == "high"


def test_benign_activity_and_false_positive_guardrails() -> None:
    payload = {
        "user_baselines": {
            "Alice@Corp.com ": {
                "known_ips": ["198.51.100.14"],
                "known_countries": ["US"],
                "known_devices": ["macbook-alice"],
                "typical_hours_utc": [14, 15, 16, 17, 18],
            }
        },
        "records": [
            {
                "username": "alice@corp.com",
                "timestamp": "2026-12-13T15:00:00Z",
                "ip_address": "198.51.100.14",
                "status": "success",
                "country": "US",
                "device_id": "macbook-alice",
                "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/126.0",
                "mfa_used": True,
            },
            {
                "username": "alice@corp.com",
                "timestamp": "2026-12-13T16:00:00Z",
                "ip_address": "198.51.100.77",
                "status": "success",
                "country": "US",
                "device_id": "macbook-alice",
                "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X) Safari/17.5",
                "mfa_used": True,
            },
            {
                "username": "brandnew@corp.com",
                "timestamp": "2026-12-13T16:15:00Z",
                "ip_address": "203.0.113.40",
                "status": "success",
                "country": "CA",
                "device_id": "new-laptop",
                "user_agent": "Mozilla/5.0 Firefox/128.0",
                "mfa_used": True,
            },
        ],
    }
    res = analyze_logins(AnalyzeRequest.model_validate(payload))
    assert res.summary.suspicious_records == 0
    assert res.summary.benign_records == 3
    assert res.findings == []
    assert res.records[0].risk_score == 0
    assert res.records[0].severity == "none"
    assert res.records[1].risk_score == 10
    assert res.records[1].severity == "low"
    assert res.records[1].is_suspicious is False
    assert res.records[2].risk_score == 0


def test_empirical_baseline_fallback_requires_two_prior_benign_logins() -> None:
    # No user_baselines provided: 2 prior benign logins in US establish empirical baseline;
    # 3rd login from unseen country+device without MFA triggers baseline_context_anomaly + mfa_gap.
    payload = {
        "records": [
            {
                "username": "emp@corp.com",
                "timestamp": "2026-12-13T14:00:00Z",
                "ip_address": "198.51.100.10",
                "status": "success",
                "country": "US",
                "device_id": "laptop-emp-1",
                "mfa_used": True,
            },
            {
                "username": "emp@corp.com",
                "timestamp": "2026-12-13T15:00:00Z",
                "ip_address": "198.51.100.10",
                "status": "success",
                "country": "US",
                "device_id": "laptop-emp-1",
                "mfa_used": True,
            },
            {
                "username": "emp@corp.com",
                "timestamp": "2026-12-15T16:00:00Z",
                "ip_address": "203.0.113.200",
                "status": "success",
                "country": "BR",
                "device_id": "unknown-phone-9",
                "mfa_used": False,
            },
        ]
    }
    res = analyze_logins(AnalyzeRequest.model_validate(payload))
    assert res.records[0].is_suspicious is False
    assert res.records[1].is_suspicious is False
    assert res.records[2].is_suspicious is True
    assert res.records[2].risk_score == 60
    sig_ids = {s.rule_id for s in res.records[2].signals}
    assert sig_ids == {"baseline_context_anomaly", "rapid_session_switching_or_mfa_gap"}


def test_non_default_config_thresholds() -> None:
    payload = {
        "config": {
            "risk_threshold": 30,
            "brute_force_failure_threshold": 3,
            "brute_force_window_minutes": 10,
        },
        "records": [
            {
                "username": "cfg@corp.com",
                "timestamp": "2026-12-13T05:00:00Z",
                "ip_address": "198.51.100.50",
                "status": "failure",
            },
            {
                "username": "cfg@corp.com",
                "timestamp": "2026-12-13T05:01:00Z",
                "ip_address": "198.51.100.50",
                "status": "failure",
            },
            {
                "username": "cfg@corp.com",
                "timestamp": "2026-12-13T05:02:00Z",
                "ip_address": "198.51.100.50",
                "status": "failure",
            },
            {
                "username": "other@corp.com",
                "timestamp": "2026-12-13T05:10:00Z",
                "ip_address": "198.51.100.51",
                "status": "success",
                "user_agent": "curl/8.5.0",
                "mfa_used": True,
            },
        ],
    }
    res = analyze_logins(AnalyzeRequest.model_validate(payload))
    # 3 failures meet custom brute_force_failure_threshold=3
    assert all(r.is_suspicious for r in res.records[:3])
    assert any(s.rule_id == "brute_force_burst" for s in res.records[0].signals)
    # curl/ (+30) crosses custom risk_threshold=30
    assert res.records[3].risk_score == 30
    assert res.records[3].is_suspicious is True


def test_chronological_evaluation_preserves_input_order_and_avoids_id_collision() -> None:
    payload = {
        "records": [
            {
                "record_id": "rec-001",
                "username": "User@Corp.com",
                "timestamp": "2026-12-13T09:05:00Z",
                "ip_address": "198.51.100.9",
                "status": "success",
            },
            {
                "username": "user@corp.com",
                "timestamp": "2026-12-13T09:00:00Z",
                "ip_address": "198.51.100.9",
                "status": "failure",
            },
            {
                "username": "user@corp.com",
                "timestamp": "2026-12-13T09:01:00Z",
                "ip_address": "198.51.100.9",
                "status": "failure",
            },
            {
                "username": "user@corp.com",
                "timestamp": "2026-12-13T09:02:00Z",
                "ip_address": "198.51.100.9",
                "status": "failure",
            },
            {
                "username": "user@corp.com",
                "timestamp": "2026-12-13T09:03:00Z",
                "ip_address": "198.51.100.9",
                "status": "failure",
            },
            {
                "username": "user@corp.com",
                "timestamp": "2026-12-13T09:04:00Z",
                "ip_address": "198.51.100.9",
                "status": "failure",
            },
        ]
    }
    res = analyze_logins(AnalyzeRequest.model_validate(payload))
    assert [r.record_id for r in res.records] == [
        "rec-001",
        "rec-002",
        "rec-003",
        "rec-004",
        "rec-005",
        "rec-006",
    ]
    assert res.records[0].status == "success"
    assert res.records[0].risk_score == 80
    assert res.records[0].severity == "critical"


def test_large_single_user_5000_record_batch_performance() -> None:
    base_ts = datetime(2026, 12, 13, 0, 0, 0, tzinfo=timezone.utc)
    records = []
    # 2500 failures followed by 2500 successes alternating US / GB within ~83 minutes
    for i in range(2500):
        records.append(
            {
                "username": "bulkuser@corp.com",
                "timestamp": (base_ts + timedelta(seconds=i)).isoformat(),
                "ip_address": "198.51.100.77",
                "status": "failure",
                "country": "US" if i % 2 == 0 else "GB",
            }
        )
    for i in range(2500):
        records.append(
            {
                "username": "bulkuser@corp.com",
                "timestamp": (base_ts + timedelta(seconds=2500 + i)).isoformat(),
                "ip_address": "198.51.100.77" if i % 2 == 0 else "203.0.113.88",
                "status": "success",
                "country": "US" if i % 2 == 0 else "GB",
            }
        )

    req = AnalyzeRequest.model_validate({"records": records})
    start = time.perf_counter()
    res = analyze_logins(req)
    elapsed = time.perf_counter() - start

    assert res.summary.total_records == 5000
    assert res.summary.suspicious_records == 5000
    assert elapsed < 3.0, f"5000-record single-user batch took too long: {elapsed:.2f}s"


@pytest.mark.parametrize("preset", SHOWCASE_PRESETS, ids=lambda p: p["id"])
def test_all_showcase_presets_run_cleanly(preset: dict) -> None:
    req = AnalyzeRequest.model_validate(preset["payload"])
    res = analyze_logins(req)
    assert res.summary.total_records == len(req.records)
    if preset["id"] == "benign_baseline_activity":
        assert res.summary.suspicious_records == 0
        assert res.findings == []
    else:
        assert res.summary.suspicious_records >= 1
        assert len(res.findings) >= 1
