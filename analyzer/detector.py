"""Multi-signal behavioral & security detection engine for login records."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from analyzer.geo import (
    classify_user_agent,
    has_anonymizer_asn,
    haversine_km,
    is_tor_exit_ip,
    resolve_coordinates,
)
from analyzer.schemas import (
    AnalysisConfig,
    AnalyzedRecordOut,
    AnalyzeRequest,
    AnalyzeResponse,
    FindingOut,
    LoginRecord,
    SignalOut,
    SummaryOut,
)

RECOMMENDED_ACTIONS: dict[str, str] = {
    "brute_force_burst": (
        "Revoke active sessions, enforce immediate password & MFA reset, and rate-limit or block source IP."
    ),
    "account_compromise_after_brute_force": (
        "Revoke active sessions, force credential rotation, and audit post-login actions."
    ),
    "credential_stuffing_spray": (
        "Block offending source IPs at WAF/IdP, enable step-up MFA, and audit targeted accounts for compromise."
    ),
    "impossible_travel": (
        "Terminate active tokens, challenge user via out-of-band MFA, and verify travel or VPN usage."
    ),
    "risky_network_or_automation": (
        "Block Tor/anonymizer or scripted automation traffic and require phishing-resistant MFA."
    ),
    "rapid_session_switching_or_mfa_gap": (
        "Invalidate concurrent sessions across ASNs/IPs and enforce MFA on unrecognized devices or locations."
    ),
    "baseline_context_anomaly": (
        "Trigger step-up verification and confirm recent device and location changes with the account owner."
    ),
}

_MAX_GEO_ENTRIES_PER_USER = 64
_MAX_SUCCESS_NET_ENTRIES_PER_USER = 32


@dataclass
class _EmpiricalBaseline:
    benign_count: int = 0
    known_countries: set[str] = field(default_factory=set)
    known_devices: set[str] = field(default_factory=set)
    known_ips: set[str] = field(default_factory=set)
    known_hours: set[int] = field(default_factory=set)

    def add(self, rec: LoginRecord, ts: datetime) -> None:
        self.benign_count += 1
        if rec.country:
            self.known_countries.add(rec.country)
        if rec.device_id:
            self.known_devices.add(rec.device_id)
        self.known_ips.add(rec.ip_address)
        self.known_hours.add(ts.hour)


def score_to_severity(score: int) -> str:
    """Map numeric risk score (0..100) to canonical severity level."""
    if score <= 0:
        return "none"
    if score <= 24:
        return "low"
    if score <= 49:
        return "medium"
    if score <= 74:
        return "high"
    return "critical"


def _add_signal(
    signals_by_idx: dict[int, list[SignalOut]],
    idx: int,
    signal: SignalOut,
) -> None:
    existing = signals_by_idx[idx]
    for pos, cur in enumerate(existing):
        if cur.rule_id == signal.rule_id:
            if signal.weight > cur.weight:
                existing[pos] = signal
            return
    existing.append(signal)


def _detect_brute_force(
    ordered: list[tuple[int, LoginRecord, datetime]],
    config: AnalysisConfig,
    signals_by_idx: dict[int, list[SignalOut]],
) -> None:
    window = timedelta(minutes=config.brute_force_window_minutes)
    threshold = config.brute_force_failure_threshold

    by_user: dict[str, list[tuple[int, LoginRecord, datetime]]] = defaultdict(list)
    for item in ordered:
        by_user[item[1].username].append(item)

    for username, items in by_user.items():
        failures = [it for it in items if it[1].status == "failure"]

        # O(N) sliding window + disjoint interval merge so each failure is flagged at most once
        merged_intervals: list[list[Any]] = []
        left = 0
        for right in range(len(failures)):
            while failures[right][2] - failures[left][2] > window:
                left += 1
            count = right - left + 1
            if count >= threshold:
                span_min = round((failures[right][2] - failures[left][2]).total_seconds() / 60.0, 2)
                if merged_intervals and left <= merged_intervals[-1][1]:
                    merged_intervals[-1][1] = right
                    if count > merged_intervals[-1][2]:
                        merged_intervals[-1][2] = count
                    if span_min > merged_intervals[-1][3]:
                        merged_intervals[-1][3] = span_min
                else:
                    merged_intervals.append([left, right, count, span_min])

        for m_left, m_right, max_count, max_span in merged_intervals:
            sig = SignalOut(
                rule_id="brute_force_burst",
                name="Brute-Force Failure Burst",
                severity=score_to_severity(55),
                weight=55,
                description=(
                    f"{max_count} failed logins for {username} within "
                    f"{config.brute_force_window_minutes} minutes"
                ),
                evidence={
                    "failure_count": max_count,
                    "window_minutes": config.brute_force_window_minutes,
                    "observed_span_minutes": max_span,
                },
            )
            for pos in range(m_left, m_right + 1):
                _add_signal(signals_by_idx, failures[pos][0], sig)

        # Post-failure compromise detection (O(N) amortized using a deque)
        recent_failures: deque[tuple[int, LoginRecord, datetime]] = deque()
        for idx, rec, ts in items:
            if rec.status == "failure":
                recent_failures.append((idx, rec, ts))
            else:
                while recent_failures and ts - recent_failures[0][2] > window:
                    recent_failures.popleft()
                if len(recent_failures) >= threshold - 1:
                    fail_count = len(recent_failures)
                    span_min = round((ts - recent_failures[0][2]).total_seconds() / 60.0, 2)
                    _add_signal(
                        signals_by_idx,
                        idx,
                        SignalOut(
                            rule_id="brute_force_burst",
                            name="Brute-Force Failure Burst",
                            severity=score_to_severity(55),
                            weight=55,
                            description=(
                                f"Successful login for {username} immediately after "
                                f"{fail_count} failures in {span_min} minutes"
                            ),
                            evidence={
                                "failure_count": fail_count,
                                "window_minutes": config.brute_force_window_minutes,
                                "observed_span_minutes": span_min,
                            },
                        ),
                    )
                    _add_signal(
                        signals_by_idx,
                        idx,
                        SignalOut(
                            rule_id="account_compromise_after_brute_force",
                            name="Account Compromise After Brute Force",
                            severity=score_to_severity(25),
                            weight=25,
                            description=(
                                f"Successful authentication following {fail_count} rapid failed "
                                f"attempts indicates likely credential compromise"
                            ),
                            evidence={
                                "preceding_failures": fail_count,
                                "preceding_record_ids": [f[1].record_id for f in recent_failures],
                            },
                        ),
                    )
                recent_failures.clear()


def _detect_credential_stuffing_spray(
    ordered: list[tuple[int, LoginRecord, datetime]],
    signals_by_idx: dict[int, list[SignalOut]],
) -> None:
    window = timedelta(minutes=30)

    # 1. IP-centric password spray / stuffing (>= 4 distinct usernames within 30 min, >= 2 failures)
    by_ip: dict[str, list[tuple[int, LoginRecord, datetime]]] = defaultdict(list)
    for item in ordered:
        by_ip[item[1].ip_address].append(item)

    for ip_addr, items in by_ip.items():
        user_counts: dict[str, int] = defaultdict(int)
        failure_count = 0
        merged_intervals: list[list[int]] = []
        left = 0

        for right in range(len(items)):
            r_rec = items[right][1]
            user_counts[r_rec.username] += 1
            if r_rec.status == "failure":
                failure_count += 1

            while items[right][2] - items[left][2] > window:
                l_rec = items[left][1]
                user_counts[l_rec.username] -= 1
                if user_counts[l_rec.username] == 0:
                    del user_counts[l_rec.username]
                if l_rec.status == "failure":
                    failure_count -= 1
                left += 1

            distinct_users = len(user_counts)
            if distinct_users >= 4 and failure_count >= 2:
                if merged_intervals and left <= merged_intervals[-1][1]:
                    merged_intervals[-1][1] = right
                    if distinct_users > merged_intervals[-1][2]:
                        merged_intervals[-1][2] = distinct_users
                    if failure_count > merged_intervals[-1][3]:
                        merged_intervals[-1][3] = failure_count
                else:
                    merged_intervals.append([left, right, distinct_users, failure_count])

        for m_left, m_right, max_users, max_failures in merged_intervals:
            sig = SignalOut(
                rule_id="credential_stuffing_spray",
                name="Credential Stuffing / Password Spray",
                severity=score_to_severity(55),
                weight=55,
                description=(
                    f"IP {ip_addr} targeted {max_users} distinct accounts "
                    f"within 30 minutes ({max_failures} failures)"
                ),
                evidence={
                    "mode": "ip_spray",
                    "ip_address": ip_addr,
                    "distinct_usernames": max_users,
                    "failure_count": max_failures,
                    "window_minutes": 30,
                },
            )
            for pos in range(m_left, m_right + 1):
                _add_signal(signals_by_idx, items[pos][0], sig)

    # 2. Distributed brute force (>= 4 distinct IPs failing against same username within 30 min)
    failures_by_user: dict[str, list[tuple[int, LoginRecord, datetime]]] = defaultdict(list)
    for item in ordered:
        if item[1].status == "failure":
            failures_by_user[item[1].username].append(item)

    for username, items in failures_by_user.items():
        ip_counts: dict[str, int] = defaultdict(int)
        merged_intervals = []
        left = 0

        for right in range(len(items)):
            r_ip = items[right][1].ip_address
            ip_counts[r_ip] += 1

            while items[right][2] - items[left][2] > window:
                l_ip = items[left][1].ip_address
                ip_counts[l_ip] -= 1
                if ip_counts[l_ip] == 0:
                    del ip_counts[l_ip]
                left += 1

            distinct_ips = len(ip_counts)
            if distinct_ips >= 4:
                if merged_intervals and left <= merged_intervals[-1][1]:
                    merged_intervals[-1][1] = right
                    if distinct_ips > merged_intervals[-1][2]:
                        merged_intervals[-1][2] = distinct_ips
                else:
                    merged_intervals.append([left, right, distinct_ips])

        for m_left, m_right, max_ips in merged_intervals:
            sig = SignalOut(
                rule_id="credential_stuffing_spray",
                name="Distributed Credential Stuffing",
                severity=score_to_severity(55),
                weight=55,
                description=(
                    f"{max_ips} distinct IPs failed authentication against "
                    f"{username} within 30 minutes"
                ),
                evidence={
                    "mode": "distributed_brute_force",
                    "username": username,
                    "distinct_ips": max_ips,
                    "window_minutes": 30,
                },
            )
            for pos in range(m_left, m_right + 1):
                pos_idx = items[pos][0]
                if any(s.rule_id == "credential_stuffing_spray" for s in signals_by_idx[pos_idx]):
                    continue
                _add_signal(signals_by_idx, pos_idx, sig)


def _baseline_sets_for_user(
    username: str,
    request: AnalyzeRequest,
    empirical: _EmpiricalBaseline,
) -> tuple[set[str], set[str], set[str], set[int]]:
    if username in request.user_baselines:
        bl = request.user_baselines[username]
        return (
            set(bl.known_countries),
            set(bl.known_devices),
            set(bl.known_ips),
            set(bl.typical_hours_utc),
        )
    if empirical.benign_count < 2:
        return (set(), set(), set(), set())
    return (
        empirical.known_countries,
        empirical.known_devices,
        empirical.known_ips,
        empirical.known_hours if empirical.benign_count >= 3 else set(),
    )


def _is_baseline_anchored(
    rec: LoginRecord,
    known_countries: set[str],
    known_ips: set[str],
) -> bool:
    if rec.ip_address in known_ips:
        return True
    if rec.country and rec.country in known_countries:
        return True
    return False


def analyze_logins(request: AnalyzeRequest) -> AnalyzeResponse:
    """Analyze a batch of login records and return scored records, findings, and summary."""
    config = request.config
    indexed: list[tuple[int, LoginRecord, datetime]] = [
        (idx, rec, rec.parsed_timestamp()) for idx, rec in enumerate(request.records)
    ]
    ordered = sorted(indexed, key=lambda item: (item[2], item[0]))

    signals_by_idx: dict[int, list[SignalOut]] = defaultdict(list)

    # Batch / sliding-window correlation rules
    _detect_brute_force(ordered, config, signals_by_idx)
    _detect_credential_stuffing_spray(ordered, signals_by_idx)

    # Chronological per-user & per-record rules (3, 4, 5, 6) with bounded O(1) per-record state
    recent_success_by_net: dict[str, dict[tuple[str, str], tuple[LoginRecord, datetime]]] = (
        defaultdict(dict)
    )
    latest_geo_by_coord: dict[
        str,
        dict[tuple[float, float, str], tuple[int, LoginRecord, datetime, tuple[float, float]]],
    ] = defaultdict(dict)
    empirical_baselines: dict[str, _EmpiricalBaseline] = defaultdict(_EmpiricalBaseline)

    for idx, rec, ts in ordered:
        username = rec.username
        empirical = empirical_baselines[username]
        known_countries, known_devices, known_ips, typical_hours = _baseline_sets_for_user(
            username, request, empirical
        )

        # Rule 3: Impossible Travel (+75, critical)
        coords = resolve_coordinates(rec.latitude, rec.longitude, rec.country, rec.city)
        if coords is not None:
            geo_map = latest_geo_by_coord[username]
            # Prune entries older than 24 hours from the front (ordered by recency)
            stale_keys: list[tuple[float, float, str]] = []
            for k, (_, _, prev_ts, _) in geo_map.items():
                if (ts - prev_ts).total_seconds() > 86400:
                    stale_keys.append(k)
                else:
                    break
            for k in stale_keys:
                del geo_map[k]

            best_travel: dict[str, Any] | None = None
            for prev_idx, prev_rec, prev_ts, prev_coords in geo_map.values():
                dt_seconds = (ts - prev_ts).total_seconds()
                if dt_seconds < 0 or dt_seconds > 86400:
                    continue
                dt_hours = dt_seconds / 3600.0
                distance_km = haversine_km(prev_coords[0], prev_coords[1], coords[0], coords[1])
                if distance_km <= 100.0:
                    continue
                if not (rec.status == "success" or prev_rec.status == "success" or dt_hours <= 1.0):
                    continue

                if dt_hours == 0.0:
                    simultaneous = True
                    speed_kmh: float | None = None
                    exceeds = True
                else:
                    simultaneous = False
                    speed_kmh = round(distance_km / dt_hours, 2)
                    exceeds = speed_kmh > config.impossible_travel_speed_kmh

                if not exceeds:
                    continue

                rank_key = (1 if simultaneous else 0, speed_kmh or 0.0, distance_km)
                if best_travel is None or rank_key > best_travel["rank_key"]:
                    best_travel = {
                        "rank_key": rank_key,
                        "prev_idx": prev_idx,
                        "prev_rec": prev_rec,
                        "distance_km": round(distance_km, 2),
                        "dt_hours": round(dt_hours, 4),
                        "speed_kmh": speed_kmh,
                        "simultaneous": simultaneous,
                    }

            if best_travel is not None:
                prev_idx = best_travel["prev_idx"]
                prev_rec = best_travel["prev_rec"]
                target_idx = idx
                if (
                    best_travel["simultaneous"]
                    and _is_baseline_anchored(rec, known_countries, known_ips)
                    and not _is_baseline_anchored(prev_rec, known_countries, known_ips)
                ):
                    target_idx = prev_idx
                    anchor_rec = rec
                else:
                    anchor_rec = prev_rec

                src_loc = anchor_rec.city or anchor_rec.country or "prior location"
                dst_rec = prev_rec if target_idx == prev_idx else rec
                dst_loc = dst_rec.city or dst_rec.country or "current location"
                if best_travel["simultaneous"]:
                    desc = (
                        f"Simultaneous logins {best_travel['distance_km']} km apart "
                        f"({src_loc} vs {dst_loc}) for {username}"
                    )
                else:
                    desc = (
                        f"Impossible travel of {best_travel['distance_km']} km in "
                        f"{best_travel['dt_hours']:.2f}h ({best_travel['speed_kmh']} km/h) "
                        f"from {src_loc} to {dst_loc}"
                    )

                _add_signal(
                    signals_by_idx,
                    target_idx,
                    SignalOut(
                        rule_id="impossible_travel",
                        name="Impossible Travel",
                        severity=score_to_severity(75),
                        weight=75,
                        description=desc,
                        evidence={
                            "distance_km": best_travel["distance_km"],
                            "delta_hours": best_travel["dt_hours"],
                            "speed_kmh": best_travel["speed_kmh"],
                            "simultaneous_locations": best_travel["simultaneous"],
                            "prior_record_id": anchor_rec.record_id,
                            "threshold_kmh": config.impossible_travel_speed_kmh,
                        },
                    ),
                )

            coord_key = (round(coords[0], 4), round(coords[1], 4), rec.status)
            if coord_key in geo_map:
                del geo_map[coord_key]
            geo_map[coord_key] = (idx, rec, ts, coords)
            while len(geo_map) > _MAX_GEO_ENTRIES_PER_USER:
                oldest_key = next(iter(geo_map))
                del geo_map[oldest_key]

        # Rule 4: Risky Network or Automation (+50 high / +30 medium)
        tor_exit = is_tor_exit_ip(rec.ip_address)
        ua_class = classify_user_agent(rec.user_agent)
        anon_asn = has_anonymizer_asn(rec.asn)

        high_risk_net = (
            tor_exit
            or ua_class == "attack_tool"
            or (
                anon_asn
                and (
                    ua_class == "automated_script"
                    or rec.status == "failure"
                    or rec.mfa_used is False
                )
            )
        )
        if high_risk_net:
            markers: list[str] = []
            if tor_exit:
                markers.append("Tor exit IP")
            if ua_class == "attack_tool":
                markers.append(f"attack-tool User-Agent ({rec.user_agent})")
            if anon_asn:
                markers.append(f"anonymizer ASN ({rec.asn})")
            if ua_class == "automated_script":
                markers.append(f"automated UA ({rec.user_agent})")
            _add_signal(
                signals_by_idx,
                idx,
                SignalOut(
                    rule_id="risky_network_or_automation",
                    name="High-Risk Network or Attack Automation",
                    severity=score_to_severity(50),
                    weight=50,
                    description=f"High-risk network/automation indicators: {', '.join(markers)}",
                    evidence={
                        "tor_exit": tor_exit,
                        "ua_class": ua_class,
                        "anonymizer_asn": anon_asn,
                        "markers": markers,
                    },
                ),
            )
        elif ua_class == "automated_script" or anon_asn:
            markers = []
            if ua_class == "automated_script":
                markers.append(f"automated script UA ({rec.user_agent})")
            if anon_asn:
                markers.append(f"anonymizer ASN ({rec.asn})")
            _add_signal(
                signals_by_idx,
                idx,
                SignalOut(
                    rule_id="risky_network_or_automation",
                    name="Automated Client or Anonymizer ASN",
                    severity=score_to_severity(30),
                    weight=30,
                    description=f"Moderate automation/network indicator: {', '.join(markers)}",
                    evidence={
                        "tor_exit": False,
                        "ua_class": ua_class,
                        "anonymizer_asn": anon_asn,
                        "markers": markers,
                    },
                ),
            )

        # Rule 5: Baseline Context Anomaly (+10..+30 capped)
        unseen_country = bool(known_countries and rec.country and rec.country not in known_countries)
        unseen_device = bool(known_devices and rec.device_id and rec.device_id not in known_devices)
        unseen_ip = bool(known_ips and rec.ip_address not in known_ips)
        off_hours = bool(typical_hours and ts.hour not in typical_hours)

        factor_weights: list[tuple[str, int, str]] = []
        if unseen_country:
            factor_weights.append(("unseen_country", 20, f"unseen country '{rec.country}'"))
        if unseen_device:
            factor_weights.append(("unseen_device", 15, f"unseen device '{rec.device_id}'"))
        if unseen_ip:
            factor_weights.append(("unseen_ip", 10, f"unseen IP {rec.ip_address}"))
        if off_hours:
            factor_weights.append(("off_hours", 10, f"off-hours UTC ({ts.hour:02d}:00)"))

        if factor_weights:
            combined_weight = min(30, sum(w for _, w, _ in factor_weights))
            _add_signal(
                signals_by_idx,
                idx,
                SignalOut(
                    rule_id="baseline_context_anomaly",
                    name="Baseline Context Anomaly",
                    severity=score_to_severity(combined_weight),
                    weight=combined_weight,
                    description="Deviation from user baseline: "
                    + ", ".join(label for _, _, label in factor_weights),
                    evidence={
                        "factors": [name for name, _, _ in factor_weights],
                        "raw_weight": sum(w for _, w, _ in factor_weights),
                        "capped_weight": combined_weight,
                    },
                ),
            )

        # Rule 6: Rapid Session Switching (+50 high) or MFA Gap on New Context (+30 medium)
        if rec.status == "success":
            net_map = recent_success_by_net[username]
            stale_net_keys: list[tuple[str, str]] = []
            for k, (_, prev_ts) in net_map.items():
                if (ts - prev_ts).total_seconds() > 300:
                    stale_net_keys.append(k)
                else:
                    break
            for k in stale_net_keys:
                del net_map[k]

            rapid_switch_peer: tuple[LoginRecord, float] | None = None
            rec_asn_norm = rec.asn.strip().lower() if rec.asn else ""
            for prev_rec, prev_ts in reversed(list(net_map.values())):
                delta_sec = (ts - prev_ts).total_seconds()
                if 0 <= delta_sec <= 300:
                    diff_ip = prev_rec.ip_address != rec.ip_address
                    prev_asn_norm = prev_rec.asn.strip().lower() if prev_rec.asn else ""
                    diff_asn = bool(prev_asn_norm and rec_asn_norm and prev_asn_norm != rec_asn_norm)
                    if diff_ip or diff_asn:
                        rapid_switch_peer = (prev_rec, round(delta_sec / 60.0, 2))
                        break

            if rapid_switch_peer is not None:
                peer_rec, delta_min = rapid_switch_peer
                _add_signal(
                    signals_by_idx,
                    idx,
                    SignalOut(
                        rule_id="rapid_session_switching_or_mfa_gap",
                        name="Rapid Multi-IP / Multi-ASN Session Switching",
                        severity=score_to_severity(50),
                        weight=50,
                        description=(
                            f"Successful login from {rec.ip_address} ({rec.asn or 'unknown ASN'}) "
                            f"within {delta_min} minutes of session from {peer_rec.ip_address}"
                        ),
                        evidence={
                            "subtype": "rapid_session_switching",
                            "prior_record_id": peer_rec.record_id,
                            "prior_ip": peer_rec.ip_address,
                            "prior_asn": peer_rec.asn,
                            "delta_minutes": delta_min,
                        },
                    ),
                )
            elif rec.mfa_used is False and unseen_country and unseen_device:
                _add_signal(
                    signals_by_idx,
                    idx,
                    SignalOut(
                        rule_id="rapid_session_switching_or_mfa_gap",
                        name="MFA Gap on New Country & Device",
                        severity=score_to_severity(30),
                        weight=30,
                        description=(
                            f"Successful login without MFA from unseen country '{rec.country}' "
                            f"and unseen device '{rec.device_id}'"
                        ),
                        evidence={
                            "subtype": "mfa_gap",
                            "country": rec.country,
                            "device_id": rec.device_id,
                            "mfa_used": False,
                        },
                    ),
                )

            net_key = (rec.ip_address, rec_asn_norm)
            if net_key in net_map:
                del net_map[net_key]
            net_map[net_key] = (rec, ts)
            while len(net_map) > _MAX_SUCCESS_NET_ENTRIES_PER_USER:
                oldest_net_key = next(iter(net_map))
                del net_map[oldest_net_key]

        current_score = min(100, max(0, sum(s.weight for s in signals_by_idx[idx])))
        if rec.status == "success" and current_score < config.risk_threshold:
            empirical.add(rec, ts)

    # Build output records in caller's original input order
    analyzed_records: list[AnalyzedRecordOut] = []
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "none": 0}
    triggered_rules: dict[str, int] = defaultdict(int)

    for idx, rec in enumerate(request.records):
        sigs = signals_by_idx.get(idx, [])
        sigs_sorted = sorted(sigs, key=lambda s: (-s.weight, s.rule_id))
        risk_score = min(100, max(0, sum(s.weight for s in sigs_sorted)))
        severity = score_to_severity(risk_score)
        is_suspicious = risk_score >= config.risk_threshold
        reasons = [s.description for s in sigs_sorted]

        severity_counts[severity] += 1
        for sig in sigs_sorted:
            triggered_rules[sig.rule_id] += 1

        analyzed_records.append(
            AnalyzedRecordOut(
                record_id=rec.record_id or f"rec-{idx + 1:03d}",
                username=rec.username,
                timestamp=rec.timestamp,
                ip_address=rec.ip_address,
                status=rec.status,
                country=rec.country,
                city=rec.city,
                device_id=rec.device_id,
                asn=rec.asn,
                mfa_used=rec.mfa_used,
                is_suspicious=is_suspicious,
                risk_score=risk_score,
                severity=severity,
                reasons=reasons,
                signals=sigs_sorted,
            )
        )

    findings = _aggregate_findings(analyzed_records)

    suspicious_list = [r for r in analyzed_records if r.is_suspicious]
    total_records = len(analyzed_records)
    suspicious_count = len(suspicious_list)
    benign_count = total_records - suspicious_count
    highest_risk = max((r.risk_score for r in analyzed_records), default=0)

    summary = SummaryOut(
        total_records=total_records,
        suspicious_records=suspicious_count,
        benign_records=benign_count,
        suspicious_rate=round(suspicious_count / total_records, 4) if total_records else 0.0,
        highest_risk_score=highest_risk,
        severity_counts=severity_counts,
        triggered_rules=dict(sorted(triggered_rules.items())),
        affected_users=sorted({r.username for r in suspicious_list}),
        flagged_ips=sorted({r.ip_address for r in suspicious_list}),
    )

    return AnalyzeResponse(
        summary=summary,
        findings=findings,
        records=analyzed_records,
    )


def _aggregate_findings(records: list[AnalyzedRecordOut]) -> list[FindingOut]:
    clusters: dict[tuple[str, str], list[AnalyzedRecordOut]] = defaultdict(list)

    for rec in records:
        if not rec.is_suspicious or not rec.signals:
            continue
        primary_sig = max(rec.signals, key=lambda s: (s.weight, s.rule_id))
        primary_rule_id = primary_sig.rule_id
        if (
            primary_rule_id == "credential_stuffing_spray"
            and primary_sig.evidence.get("mode") == "ip_spray"
        ):
            cluster_key = rec.ip_address
        else:
            cluster_key = rec.username
        clusters[(primary_rule_id, cluster_key)].append(rec)

    raw_findings: list[tuple[int, str, str, dict[str, Any]]] = []
    for (rule_id, cluster_key), cluster_recs in clusters.items():
        max_score = max(r.risk_score for r in cluster_recs)
        severity = score_to_severity(max_score)
        ip_addresses = list(dict.fromkeys(r.ip_address for r in cluster_recs))
        record_ids = [r.record_id for r in cluster_recs]

        seen_reasons: set[str] = set()
        reasons: list[str] = []
        for r in cluster_recs:
            for reason in r.reasons:
                if reason not in seen_reasons:
                    seen_reasons.add(reason)
                    reasons.append(reason)

        unique_users = list(dict.fromkeys(r.username for r in cluster_recs))
        has_compromise = any(
            s.rule_id == "account_compromise_after_brute_force"
            for r in cluster_recs
            for s in r.signals
        )

        if rule_id == "brute_force_burst":
            if has_compromise:
                title = f"Brute-force burst & post-failure compromise for {cluster_key}"
            else:
                title = f"Brute-force login burst targeting {cluster_key}"
        elif rule_id == "credential_stuffing_spray":
            if len(unique_users) > 1:
                title = f"Credential stuffing / password spray from {cluster_key} ({len(unique_users)} users)"
            else:
                title = f"Distributed credential stuffing against {cluster_key}"
        elif rule_id == "impossible_travel":
            title = f"Impossible travel detected for {cluster_key}"
        elif rule_id == "risky_network_or_automation":
            title = f"Risky anonymizer or automated attack traffic for {cluster_key}"
        elif rule_id == "rapid_session_switching_or_mfa_gap":
            title = f"Rapid session switching / MFA gap for {cluster_key}"
        else:
            title = f"Suspicious login anomaly ({rule_id}) for {cluster_key}"

        display_user = (
            unique_users[0]
            if len(unique_users) == 1
            else f"{unique_users[0]} (+{len(unique_users) - 1} more)"
        )

        raw_findings.append(
            (
                max_score,
                rule_id,
                cluster_key,
                {
                    "title": title,
                    "rule_id": rule_id,
                    "severity": severity,
                    "risk_score": max_score,
                    "username": display_user,
                    "ip_addresses": ip_addresses,
                    "record_ids": record_ids,
                    "reasons": reasons,
                    "recommended_action": RECOMMENDED_ACTIONS.get(
                        rule_id, "Investigate login context and enforce MFA verification."
                    ),
                },
            )
        )

    raw_findings.sort(key=lambda item: (-item[0], item[1], item[2]))

    findings: list[FindingOut] = []
    for idx, (_, _, _, data) in enumerate(raw_findings, start=1):
        findings.append(FindingOut(finding_id=f"FND-{idx:03d}", **data))
    return findings
