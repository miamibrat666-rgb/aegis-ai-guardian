import pytest

from aegis.child_safety_watch import (
    Alert,
    Priority,
    SignalCode,
    SignalSource,
    create_advisory,
)


@pytest.mark.parametrize(
    ("code", "source", "priority"),
    [
        (SignalCode.SUSPICIOUS_LINK_REPORTED, SignalSource.CHILD_OR_ADULT_REPORT, Priority.REVIEW),
        (SignalCode.PHISHING_REPORTED, SignalSource.CHILD_OR_ADULT_REPORT, Priority.REVIEW),
        (SignalCode.MALWARE_WARNING, SignalSource.APPROVED_DEVICE_ALERT, Priority.REVIEW),
        (SignalCode.CYBERBULLYING_REPORTED, SignalSource.CHILD_OR_ADULT_REPORT, Priority.PROMPT_ADULT_CHECK),
        (SignalCode.EXPLOITATION_CONCERN_REPORTED, SignalSource.CHILD_OR_ADULT_REPORT, Priority.PROMPT_ADULT_CHECK),
        (SignalCode.SMOKE_ALARM, SignalSource.APPROVED_HOME_SENSOR, Priority.URGENT_PHYSICAL_CHECK),
        (SignalCode.CARBON_MONOXIDE_ALARM, SignalSource.APPROVED_HOME_SENSOR, Priority.URGENT_PHYSICAL_CHECK),
        (SignalCode.WATER_LEAK, SignalSource.APPROVED_HOME_SENSOR, Priority.PROMPT_ADULT_CHECK),
        (SignalCode.UNSAFE_TEMPERATURE, SignalSource.APPROVED_HOME_SENSOR, Priority.PROMPT_ADULT_CHECK),
        (SignalCode.DOOR_OR_WINDOW_ALERT, SignalSource.APPROVED_HOME_SENSOR, Priority.REVIEW),
    ],
)
def test_known_synthetic_signals_create_advisory_only_alerts(code, source, priority):
    alert = create_advisory(code, source)
    assert isinstance(alert, Alert)
    assert alert.priority is priority
    assert alert.requires_adult_review is True
    assert alert.automatic_action_taken is False
    assert alert.event_persisted is False


def test_unapproved_signal_source_fails_closed():
    with pytest.raises(ValueError, match="not permitted"):
        create_advisory(SignalCode.SMOKE_ALARM, SignalSource.CHILD_OR_ADULT_REPORT)


@pytest.mark.parametrize("value", ["", "unknown", "child name: Alex", "https://example.invalid"])
def test_unknown_or_free_form_signal_is_rejected(value):
    with pytest.raises(ValueError):
        create_advisory(value, SignalSource.CHILD_OR_ADULT_REPORT)


def test_alert_output_contains_no_identity_or_raw_content_fields():
    alert = create_advisory(
        SignalCode.EXPLOITATION_CONCERN_REPORTED,
        SignalSource.CHILD_OR_ADULT_REPORT,
    )
    output = alert.to_dict()
    assert set(output) == {
        "signal_code",
        "priority",
        "title",
        "guidance",
        "requires_adult_review",
        "automatic_action_taken",
        "event_persisted",
    }
    assert "name" not in output
    assert "message" not in output
    assert "url" not in output


def test_carbon_monoxide_guidance_is_immediate_and_no_dispatch_occurs():
    alert = create_advisory(SignalCode.CARBON_MONOXIDE_ALARM, SignalSource.APPROVED_HOME_SENSOR)
    assert alert.priority is Priority.URGENT_PHYSICAL_CHECK
    assert "fresh air" in alert.guidance
    assert "call emergency services" in alert.guidance
    assert alert.automatic_action_taken is False
