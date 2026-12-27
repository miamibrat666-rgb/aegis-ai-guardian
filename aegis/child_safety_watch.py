"""Offline, advisory-only Child Safety Watch prototype.

This module accepts only enumerated signal codes and source types. It does not
read messages, URLs, media, location, device activity, or sensor payloads; it
does not persist events, contact anyone, or execute protective actions.
"""
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Union


class SignalCode(str, Enum):
    SUSPICIOUS_LINK_REPORTED = "suspicious_link_reported"
    PHISHING_REPORTED = "phishing_reported"
    MALWARE_WARNING = "malware_warning"
    CYBERBULLYING_REPORTED = "cyberbullying_reported"
    EXPLOITATION_CONCERN_REPORTED = "exploitation_concern_reported"
    SMOKE_ALARM = "smoke_alarm"
    CARBON_MONOXIDE_ALARM = "carbon_monoxide_alarm"
    WATER_LEAK = "water_leak"
    UNSAFE_TEMPERATURE = "unsafe_temperature"
    DOOR_OR_WINDOW_ALERT = "door_or_window_alert"


class SignalSource(str, Enum):
    CHILD_OR_ADULT_REPORT = "child_or_adult_report"
    APPROVED_DEVICE_ALERT = "approved_device_alert"
    APPROVED_HOME_SENSOR = "approved_home_sensor"


class Priority(str, Enum):
    REVIEW = "review"
    PROMPT_ADULT_CHECK = "prompt_adult_check"
    URGENT_PHYSICAL_CHECK = "urgent_physical_check"


@dataclass(frozen=True)
class Alert:
    """A transient advisory result; contains no identity or raw event content."""

    signal_code: SignalCode
    priority: Priority
    title: str
    guidance: str
    requires_adult_review: bool = True
    automatic_action_taken: bool = False
    event_persisted: bool = False

    def to_dict(self) -> dict:
        result = asdict(self)
        result["signal_code"] = self.signal_code.value
        result["priority"] = self.priority.value
        return result


# Source restrictions prevent this prototype from accepting inferred or
# unsolicited surveillance signals.
_ALLOWED_SOURCES = {
    SignalCode.SUSPICIOUS_LINK_REPORTED: {SignalSource.CHILD_OR_ADULT_REPORT},
    SignalCode.PHISHING_REPORTED: {SignalSource.CHILD_OR_ADULT_REPORT},
    SignalCode.MALWARE_WARNING: {
        SignalSource.CHILD_OR_ADULT_REPORT,
        SignalSource.APPROVED_DEVICE_ALERT,
    },
    SignalCode.CYBERBULLYING_REPORTED: {SignalSource.CHILD_OR_ADULT_REPORT},
    SignalCode.EXPLOITATION_CONCERN_REPORTED: {SignalSource.CHILD_OR_ADULT_REPORT},
    SignalCode.SMOKE_ALARM: {SignalSource.APPROVED_HOME_SENSOR},
    SignalCode.CARBON_MONOXIDE_ALARM: {SignalSource.APPROVED_HOME_SENSOR},
    SignalCode.WATER_LEAK: {SignalSource.APPROVED_HOME_SENSOR},
    SignalCode.UNSAFE_TEMPERATURE: {SignalSource.APPROVED_HOME_SENSOR},
    SignalCode.DOOR_OR_WINDOW_ALERT: {SignalSource.APPROVED_HOME_SENSOR},
}

_ALERTS = {
    SignalCode.SUSPICIOUS_LINK_REPORTED: (
        Priority.REVIEW,
        "A link was reported as suspicious",
        "Do not open the link. An adult can verify the sender and report the message through the service's official safety channel.",
    ),
    SignalCode.PHISHING_REPORTED: (
        Priority.REVIEW,
        "A possible phishing attempt was reported",
        "Do not reply, share information, or use links in the message. An adult should verify it independently.",
    ),
    SignalCode.MALWARE_WARNING: (
        Priority.REVIEW,
        "A malware warning was reported",
        "Treat the warning as unverified until checked. An adult should use the device maker's or security provider's official guidance.",
    ),
    SignalCode.CYBERBULLYING_REPORTED: (
        Priority.PROMPT_ADULT_CHECK,
        "A cyberbullying concern was reported",
        "Check in calmly with the child, listen without blame, and use the platform's reporting and support options if appropriate.",
    ),
    SignalCode.EXPLOITATION_CONCERN_REPORTED: (
        Priority.PROMPT_ADULT_CHECK,
        "A child-safety concern was reported",
        "A report is not proof of wrongdoing. A trusted adult should check the child's immediate wellbeing, preserve safety, and seek qualified help when needed.",
    ),
    SignalCode.SMOKE_ALARM: (
        Priority.URGENT_PHYSICAL_CHECK,
        "A smoke alarm signal was received",
        "Check the actual alarm and follow the household fire-safety plan. If there may be a fire or immediate danger, leave safely and call emergency services.",
    ),
    SignalCode.CARBON_MONOXIDE_ALARM: (
        Priority.URGENT_PHYSICAL_CHECK,
        "A carbon-monoxide alarm signal was received",
        "Treat an active CO alarm seriously: move everyone to fresh air and call emergency services or the local fire department from outside.",
    ),
    SignalCode.WATER_LEAK: (
        Priority.PROMPT_ADULT_CHECK,
        "A water-leak sensor signal was received",
        "An adult should check the area safely. Avoid standing water near electrical equipment and contact a qualified professional if needed.",
    ),
    SignalCode.UNSAFE_TEMPERATURE: (
        Priority.PROMPT_ADULT_CHECK,
        "A temperature-safety signal was received",
        "An adult should verify the reading and move children to a comfortable, safe environment. Seek emergency help if anyone appears seriously unwell.",
    ),
    SignalCode.DOOR_OR_WINDOW_ALERT: (
        Priority.REVIEW,
        "A door or window sensor signal was received",
        "An adult should verify the sensor and check the home using the household safety plan. The signal alone does not establish a break-in.",
    ),
}


def create_advisory(
    signal_code: Union[SignalCode, str],
    source: Union[SignalSource, str],
) -> Alert:
    """Create one transient advisory from a known, explicitly reported signal.

    Unknown values and unsupported source/signal combinations fail closed.
    No free-form content is accepted and no external action is performed.
    """
    try:
        code = signal_code if isinstance(signal_code, SignalCode) else SignalCode(signal_code)
        origin = source if isinstance(source, SignalSource) else SignalSource(source)
    except (TypeError, ValueError) as exc:
        raise ValueError("Unknown signal code or source; no alert was created.") from exc

    if origin not in _ALLOWED_SOURCES[code]:
        raise ValueError("This signal is not permitted from the supplied source.")

    priority, title, guidance = _ALERTS[code]
    return Alert(signal_code=code, priority=priority, title=title, guidance=guidance)
