from pathlib import Path
import re


SCRIPT = Path(__file__).parents[1] / "scripts" / "aegis-windows-telemetry.ps1"


def test_windows_collector_uses_fixed_https_endpoint_and_normalized_payload():
    source = SCRIPT.read_text(encoding="utf-8")
    assert '$Endpoint = "https://aegis-ai-guardian-api.onrender.com/v1/monitor/events"' in source
    payload = source.split("$Payload = @{", 1)[1].split("} | ConvertTo-Json", 1)[0]
    keys = re.findall(r"^\s*([a-z_]+)\s*=", payload, flags=re.MULTILINE)
    assert keys == [
        "event_id", "source_id", "sector", "asset_ref", "event_type", "occurred_at"
    ]


def test_windows_collector_is_read_only_and_has_no_host_control_commands():
    source = SCRIPT.read_text(encoding="utf-8").lower()
    forbidden = [
        "start-process", "invoke-expression", "set-service", "stop-service",
        "restart-computer", "register-scheduledtask", "set-executionpolicy",
        "remove-item", "stop-computer", "disable-computerrestore",
    ]
    for command in forbidden:
        assert command not in source


def test_windows_collector_maps_only_allowlisted_event_signals():
    source = SCRIPT.read_text(encoding="utf-8")
    expected = [
        '"auth_failure"', '"security_control_disabled"',
        '"unauthorized_config_change"', '"malware_detected"',
        '"web_server_process_anomaly"',
    ]
    for event_type in expected:
        assert event_type in source
    assert "Invoke-RestMethod -Method Post" in source
    assert "Get-WinEvent -FilterHashtable" in source
