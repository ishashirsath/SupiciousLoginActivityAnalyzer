"""Pydantic v2 schemas and input normalization for Suspicious Login Activity Analyzer."""

from __future__ import annotations

import ipaddress
import math
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def _clean_optional_str(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("must be a string")
    cleaned = value.strip()
    return cleaned if cleaned else None


def parse_iso8601_utc(value: Any) -> datetime:
    """Parse an ISO-8601 datetime string and normalize naive timestamps to UTC."""
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        raw = value.strip()
        if not raw or ("T" not in raw and "t" not in raw and " " not in raw):
            raise ValueError("timestamp must be a valid ISO-8601 datetime string")
        try:
            dt = datetime.fromisoformat(raw)
        except ValueError as exc:
            raise ValueError("timestamp must be a valid ISO-8601 datetime string") from exc
    else:
        raise ValueError("timestamp must be an ISO-8601 datetime string")

    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    try:
        return dt.astimezone(timezone.utc)
    except (OverflowError, ValueError) as exc:
        raise ValueError("Timestamp out of supported UTC range") from exc


class LoginRecord(BaseModel):
    """Single authentication event submitted for analysis."""

    model_config = ConfigDict(extra="ignore")

    record_id: str | None = None
    username: str
    timestamp: str
    ip_address: str
    status: Literal["success", "failure"]
    country: str | None = None
    city: str | None = None
    latitude: float | None = Field(default=None, ge=-90.0, le=90.0)
    longitude: float | None = Field(default=None, ge=-180.0, le=180.0)
    asn: str | None = None
    device_id: str | None = None
    user_agent: str | None = None
    mfa_used: bool | None = None
    auth_method: str | None = None

    @field_validator("record_id", mode="before")
    @classmethod
    def _normalize_record_id(cls, value: Any) -> str | None:
        return _clean_optional_str(value)

    @field_validator("username", mode="before")
    @classmethod
    def _normalize_username(cls, value: Any) -> str:
        if not isinstance(value, str):
            raise ValueError("username must be a non-empty string")
        cleaned = value.strip().lower()
        if not cleaned:
            raise ValueError("username must not be empty")
        return cleaned

    @field_validator("timestamp", mode="before")
    @classmethod
    def _normalize_timestamp(cls, value: Any) -> str:
        dt = parse_iso8601_utc(value)
        return dt.isoformat()

    @field_validator("ip_address", mode="before")
    @classmethod
    def _validate_ip(cls, value: Any) -> str:
        if not isinstance(value, str):
            raise ValueError("ip_address must be a valid IPv4 or IPv6 string")
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("ip_address must not be empty")
        try:
            ip_obj = ipaddress.ip_address(cleaned)
        except ValueError as exc:
            raise ValueError(f"invalid IP address: {cleaned!r}") from exc
        return str(ip_obj)

    @field_validator("status", mode="before")
    @classmethod
    def _normalize_status(cls, value: Any) -> str:
        if not isinstance(value, str):
            raise ValueError("status must be 'success' or 'failure'")
        cleaned = value.strip().lower()
        if cleaned not in {"success", "failure"}:
            raise ValueError("status must be 'success' or 'failure'")
        return cleaned

    @field_validator("country", mode="before")
    @classmethod
    def _normalize_country(cls, value: Any) -> str | None:
        cleaned = _clean_optional_str(value)
        return cleaned.upper() if cleaned is not None else None

    @field_validator("city", "asn", "device_id", "user_agent", "auth_method", mode="before")
    @classmethod
    def _normalize_optional_strings(cls, value: Any) -> str | None:
        return _clean_optional_str(value)

    @field_validator("latitude", "longitude", mode="before")
    @classmethod
    def _reject_bool_or_non_finite(cls, value: Any) -> float | None:
        if value is None:
            return None
        if isinstance(value, bool):
            raise ValueError("coordinate must be a numeric float, not boolean")
        try:
            num = float(value)
        except (TypeError, ValueError) as exc:
            raise ValueError("coordinate must be a numeric float") from exc
        if not math.isfinite(num):
            raise ValueError("coordinate must be finite")
        return num

    @model_validator(mode="after")
    def _validate_coordinate_pairing(self) -> "LoginRecord":
        if (self.latitude is None) != (self.longitude is None):
            raise ValueError("latitude and longitude must be provided together")
        return self

    def parsed_timestamp(self) -> datetime:
        return parse_iso8601_utc(self.timestamp)


class UserBaseline(BaseModel):
    """Expected historical baseline profile for a user."""

    model_config = ConfigDict(extra="ignore")

    known_ips: list[str] = Field(default_factory=list)
    known_countries: list[str] = Field(default_factory=list)
    known_devices: list[str] = Field(default_factory=list)
    typical_hours_utc: list[int] = Field(default_factory=list)

    @field_validator("known_ips", mode="before")
    @classmethod
    def _normalize_ips(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if not isinstance(value, list):
            raise ValueError("known_ips must be a list of IP strings")
        out: list[str] = []
        for item in value:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("known_ips entries must be valid IP address strings")
            try:
                out.append(str(ipaddress.ip_address(item.strip())))
            except ValueError as exc:
                raise ValueError(f"invalid baseline IP address: {item!r}") from exc
        return out

    @field_validator("known_countries", mode="before")
    @classmethod
    def _normalize_countries(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if not isinstance(value, list):
            raise ValueError("known_countries must be a list of strings")
        out: list[str] = []
        for item in value:
            if not isinstance(item, str):
                raise ValueError("known_countries entries must be strings")
            cleaned = item.strip().upper()
            if cleaned:
                out.append(cleaned)
        return out

    @field_validator("known_devices", mode="before")
    @classmethod
    def _normalize_devices(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if not isinstance(value, list):
            raise ValueError("known_devices must be a list of strings")
        out: list[str] = []
        for item in value:
            if not isinstance(item, str):
                raise ValueError("known_devices entries must be strings")
            cleaned = item.strip()
            if cleaned:
                out.append(cleaned)
        return out

    @field_validator("typical_hours_utc", mode="before")
    @classmethod
    def _validate_hours(cls, value: Any) -> list[int]:
        if value is None:
            return []
        if not isinstance(value, list):
            raise ValueError("typical_hours_utc must be a list of integers (0..23)")
        out: list[int] = []
        for item in value:
            if isinstance(item, bool) or not isinstance(item, int):
                raise ValueError("typical_hours_utc values must be integers between 0 and 23")
            if item < 0 or item > 23:
                raise ValueError("typical_hours_utc values must be between 0 and 23")
            out.append(item)
        return out


class AnalysisConfig(BaseModel):
    """Configurable thresholds for detection rules."""

    model_config = ConfigDict(extra="ignore")

    risk_threshold: int = Field(default=50, ge=1, le=100)
    brute_force_window_minutes: int = Field(default=15, ge=1, le=1440)
    brute_force_failure_threshold: int = Field(default=5, ge=2, le=100)
    impossible_travel_speed_kmh: float = Field(default=900.0, ge=100.0, le=5000.0)

    @field_validator("risk_threshold", "brute_force_window_minutes", "brute_force_failure_threshold", mode="before")
    @classmethod
    def _reject_bool_int(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("must be an integer, not boolean")
        return value

    @field_validator("impossible_travel_speed_kmh", mode="before")
    @classmethod
    def _reject_bool_or_nan_float(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("must be a number, not boolean")
        if isinstance(value, (int, float)) and not math.isfinite(float(value)):
            raise ValueError("must be finite")
        return value


class AnalyzeRequest(BaseModel):
    """Top-level payload for POST /api/analyze."""

    model_config = ConfigDict(extra="ignore")

    records: list[LoginRecord] = Field(..., min_length=1, max_length=5000)
    user_baselines: dict[str, UserBaseline] = Field(default_factory=dict)
    config: AnalysisConfig = Field(default_factory=AnalysisConfig)

    @field_validator("user_baselines", mode="before")
    @classmethod
    def _normalize_baseline_keys(cls, value: Any) -> dict[str, Any]:
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise ValueError("user_baselines must be an object mapping username to baseline")
        normalized: dict[str, Any] = {}
        for key, baseline in value.items():
            if not isinstance(key, str) or not key.strip():
                raise ValueError("user_baselines keys must be non-empty username strings")
            normalized[key.strip().lower()] = baseline
        return normalized

    @model_validator(mode="after")
    def _assign_missing_record_ids(self) -> "AnalyzeRequest":
        used_ids = {rec.record_id for rec in self.records if rec.record_id is not None}
        counter = 1
        for rec in self.records:
            if rec.record_id is None:
                while f"rec-{counter:03d}" in used_ids:
                    counter += 1
                assigned = f"rec-{counter:03d}"
                rec.record_id = assigned
                used_ids.add(assigned)
                counter += 1
        return self


class SignalOut(BaseModel):
    rule_id: str
    name: str
    severity: Literal["none", "low", "medium", "high", "critical"]
    weight: int
    description: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class AnalyzedRecordOut(BaseModel):
    record_id: str
    username: str
    timestamp: str
    ip_address: str
    status: Literal["success", "failure"]
    country: str | None = None
    city: str | None = None
    device_id: str | None = None
    asn: str | None = None
    mfa_used: bool | None = None
    is_suspicious: bool
    risk_score: int
    severity: Literal["none", "low", "medium", "high", "critical"]
    reasons: list[str]
    signals: list[SignalOut]


class FindingOut(BaseModel):
    finding_id: str
    title: str
    rule_id: str
    severity: Literal["none", "low", "medium", "high", "critical"]
    risk_score: int
    username: str
    ip_addresses: list[str]
    record_ids: list[str]
    reasons: list[str]
    recommended_action: str


class SummaryOut(BaseModel):
    total_records: int
    suspicious_records: int
    benign_records: int
    suspicious_rate: float
    highest_risk_score: int
    severity_counts: dict[str, int]
    triggered_rules: dict[str, int]
    affected_users: list[str]
    flagged_ips: list[str]


class AnalyzeResponse(BaseModel):
    summary: SummaryOut
    findings: list[FindingOut]
    records: list[AnalyzedRecordOut]
