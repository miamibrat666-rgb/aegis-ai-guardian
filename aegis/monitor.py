"""Read-only event normalization and alert correlation for authorized telemetry.

This module never connects to operational technology or sends control commands.
It stores only bounded, in-memory metadata and opaque event references.
"""
from collections import deque
from datetime import datetime, timedelta, timezone
from enum import Enum
import re
import threading
from typing import Deque, Dict, List, Tuple

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Sector(str, Enum):
    ELECTRICITY = "electricity"
    WATER = "water"
    HEALTHCARE = "healthcare"
    TELECOMMUNICATIONS = "telecommunications"
    TRANSPORTATION = "transportation"
    FUEL = "fuel"
    EMERGENCY_SERVICES = "emergency_services"
    CLOUD_SUPPORT = "cloud_support"
    OTHER = "other"


class EventType(str, Enum):
    AUTH_FAILURE = "auth_failure"
    IDENTITY_PRIVILEGE_CHANGE = "identity_privilege_change"
    MALWARE_DETECTED = "malware_detected"
    UNAUTHORIZED_CONFIG_CHANGE = "unauthorized_config_change"
    UNEXPECTED_SERVICE_ACCOUNT_USE = "unexpected_service_account_use"
    TELEMETRY_GAP = "telemetry_gap"
    SAFETY_SYSTEM_ALARM = "safety_system_alarm"
    WEB_SHELL_DETECTED = "web_shell_detected"
    CREDENTIAL_MATERIAL_EXPOSURE = "credential_material_exposure"
    SUSPICIOUS_OUTBOUND_TRAFFIC = "suspicious_outbound_traffic"
    SECURITY_CONTROL_DISABLED = "security_control_disabled"
    HIGH_VOLUME_AUTOMATED_ACTIVITY = "high_volume_automated_activity"
    WEB_SERVER_PROCESS_ANOMALY = "web_server_process_anomaly"
    UNPATCHED_CRITICAL_ASSET = "unpatched_critical_asset"
    LATERAL_MOVEMENT_INDICATOR = "lateral_movement_indicator"


class MonitorEvent(BaseModel):
    """Normalized metadata only; never submit raw logs, credentials, or patient data."""

    model_config = ConfigDict(extra="forbid")
    event_id: str = Field(min_length=8, max_length=64, pattern=r"^[A-Za-z0-9._:-]+$")
    source_id: str = Field(min_length=2, max_length=64, pattern=r"^[A-Za-z0-9._:-]+$")
    sector: Sector
    asset_ref: str = Field(min_length=2, max_length=64, pattern=r"^[A-Za-z0-9._:-]+$")
    event_type: EventType
    occurred_at: datetime

    @field_validator("occurred_at")
    @classmethod
    def timestamp_must_be_timezone_aware(cls, value):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("occurred_at must include a timezone")
        return value.astimezone(timezone.utc)


class Alert(BaseModel):
    model_config = ConfigDict(frozen=True)
    alert_id: str
    severity: str
    confidence: float
    sector: Sector
    source_id: str
    asset_ref: str
    category: str
    summary: str
    event_refs: List[str]
    created_at: datetime
    requires_human_review: bool = True
    automatic_action: bool = False


class ReadOnlyMonitor:
    """Bounded in-memory correlation engine; alerts are advisory, not commands."""

    WINDOW = timedelta(minutes=5)
    MAX_EVENTS = 2_000
    MAX_ALERTS = 500
    AUTH_FAILURE_THRESHOLD = 5

    def __init__(self):
        self._lock = threading.Lock()
        self._recent: Deque[Tuple[datetime, MonitorEvent]] = deque(maxlen=self.MAX_EVENTS)
        self._alerts: Deque[Alert] = deque(maxlen=self.MAX_ALERTS)
        # Event IDs are scoped to their authenticated source. A hostile or faulty
        # connector must not suppress another connector's independent event.
        self._seen_ids: Deque[Tuple[str, str]] = deque(maxlen=self.MAX_EVENTS)
        self._seen_set = set()

    def ingest(self, event: MonitorEvent, now=None) -> dict:
        now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        if event.occurred_at > now + timedelta(seconds=60):
            raise ValueError("event timestamp is too far in the future")
        if event.occurred_at < now - timedelta(hours=24):
            raise ValueError("event is older than the accepted 24-hour window")

        with self._lock:
            event_key = (event.source_id, event.event_id)
            if event_key in self._seen_set:
                return {"accepted": False, "duplicate": True, "alert": None}
            if len(self._seen_ids) == self.MAX_EVENTS:
                oldest = self._seen_ids[0]
                self._seen_set.discard(oldest)
            self._seen_ids.append(event_key)
            self._seen_set.add(event_key)

            cutoff = now - self.WINDOW
            while self._recent and self._recent[0][0] < cutoff:
                self._recent.popleft()
            self._recent.append((event.occurred_at, event))

            alert = self._classify(event, now)
            if alert is None and event.event_type == EventType.AUTH_FAILURE:
                related = [
                    prior for occurred, prior in self._recent
                    if occurred >= cutoff
                    and prior.event_type == EventType.AUTH_FAILURE
                    and prior.source_id == event.source_id
                    and prior.asset_ref == event.asset_ref
                ]
                if len(related) >= self.AUTH_FAILURE_THRESHOLD:
                    alert = self._make_alert(
                        event, now, "HIGH", 0.90, "repeated_authentication_failures",
                        "Repeated authentication failures detected in a five-minute window.",
                        [item.event_id for item in related],
                    )
            if alert is not None:
                self._alerts.append(alert)
            return {
                "accepted": True,
                "duplicate": False,
                "alert": alert.model_dump(mode="json") if alert else None,
            }

    def _classify(self, event, now):
        rules = {
            EventType.IDENTITY_PRIVILEGE_CHANGE: (
                "HIGH", 0.90, "identity_privilege_change",
                "A new account or security-group membership change was reported; verify that the change was authorized.",
            ),
            EventType.MALWARE_DETECTED: (
                "HIGH", 0.90, "malware_detection",
                "An authorized telemetry source reported a malware detection.",
            ),
            EventType.UNAUTHORIZED_CONFIG_CHANGE: (
                "CRITICAL", 0.95, "unauthorized_configuration_change",
                "An unauthorized configuration change was reported; urgent operator review is required.",
            ),
            EventType.UNEXPECTED_SERVICE_ACCOUNT_USE: (
                "HIGH", 0.85, "unexpected_service_account_use",
                "Unexpected service-account use was reported.",
            ),
            EventType.TELEMETRY_GAP: (
                "ELEVATED", 0.75, "telemetry_gap",
                "A monitoring telemetry gap was reported; visibility may be reduced.",
            ),
            EventType.SAFETY_SYSTEM_ALARM: (
                "CRITICAL", 0.99, "safety_system_alarm",
                "A safety-system alarm was reported; follow the facility's established emergency procedures.",
            ),
            EventType.WEB_SHELL_DETECTED: (
                "CRITICAL", 0.98, "web_shell_detection",
                "An authorized security source reported a possible web shell; preserve evidence and follow the approved incident-response plan.",
            ),
            EventType.CREDENTIAL_MATERIAL_EXPOSURE: (
                "CRITICAL", 0.98, "credential_material_exposure",
                "Possible credential or application key exposure was reported; initiate the approved credential-protection and incident-review process.",
            ),
            EventType.SUSPICIOUS_OUTBOUND_TRAFFIC: (
                "HIGH", 0.88, "suspicious_outbound_traffic",
                "An authorized source reported unusual outbound traffic; review destination, volume, and approved business context.",
            ),
            EventType.SECURITY_CONTROL_DISABLED: (
                "HIGH", 0.92, "security_control_disabled",
                "A security control was reported disabled or tampered with; verify the change and follow the approved response plan.",
            ),
            EventType.HIGH_VOLUME_AUTOMATED_ACTIVITY: (
                "HIGH", 0.85, "high_volume_automated_activity",
                "A burst of automated activity was reported; correlate authentication, application, and endpoint telemetry.",
            ),
            EventType.WEB_SERVER_PROCESS_ANOMALY: (
                "CRITICAL", 0.95, "web_server_process_anomaly",
                "Unusual web-server worker or child-process behavior was reported; preserve evidence and investigate using approved endpoint telemetry.",
            ),
            EventType.UNPATCHED_CRITICAL_ASSET: (
                "CRITICAL", 0.95, "unpatched_critical_asset",
                "An authorized inventory source reports a critical exploited vulnerability on an asset; verify exposure and prioritize the vendor security update.",
            ),
            EventType.LATERAL_MOVEMENT_INDICATOR: (
                "HIGH", 0.90, "lateral_movement_indicator",
                "Possible lateral movement was reported; correlate identity, endpoint, and network telemetry under the incident-response plan.",
            ),
        }
        rule = rules.get(event.event_type)
        if not rule:
            return None
        severity, confidence, category, summary = rule
        return self._make_alert(event, now, severity, confidence, category, summary, [event.event_id])

    @staticmethod
    def _make_alert(event, now, severity, confidence, category, summary, event_refs):
        # Alert ID is derived from opaque event references, not personal or facility data.
        import hashlib
        # Include source and asset scope so independent connectors cannot create
        # colliding alert identifiers with the same opaque event ID.
        material = event.source_id + "|" + event.asset_ref + "|" + "|".join(sorted(event_refs)) + "|" + category
        alert_id = hashlib.sha256(material.encode("utf-8")).hexdigest()[:20]
        return Alert(
            alert_id=alert_id,
            severity=severity,
            confidence=confidence,
            sector=event.sector,
            source_id=event.source_id,
            asset_ref=event.asset_ref,
            category=category,
            summary=summary,
            event_refs=event_refs[:20],
            created_at=now,
        )

    def list_alerts(self, limit=100) -> dict:
        if not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        with self._lock:
            items = list(self._alerts)[-limit:][::-1]
        return {
            "count": len(items),
            "retention": "in_memory_only",
            "automatic_actions": False,
            "items": [item.model_dump(mode="json") for item in items],
        }


monitor = ReadOnlyMonitor()
