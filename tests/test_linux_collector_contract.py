import importlib.util
from pathlib import Path
from unittest.mock import Mock

SCRIPT = Path(__file__).parents[1] / "scripts" / "aegis-linux-telemetry.py"
SPEC = importlib.util.spec_from_file_location("aegis_linux_telemetry", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def test_linux_collector_maps_only_expected_normalized_categories():
    assert MODULE.classify({"SYSLOG_IDENTIFIER": "sshd", "MESSAGE": "Failed password for invalid user"}) == "auth_failure"
    assert MODULE.classify({"SYSLOG_IDENTIFIER": "sudo", "MESSAGE": "pam_unix(sudo:auth): authentication failure"}) == "auth_failure"
    assert MODULE.classify({"SYSLOG_IDENTIFIER": "clamd", "MESSAGE": "Eicar-Test-Signature FOUND"}) == "malware_detected"
    assert MODULE.classify({"SYSLOG_IDENTIFIER": "auditd", "MESSAGE": "auditd.service: stopped"}) == "security_control_disabled"
    assert MODULE.classify({"SYSLOG_IDENTIFIER": "kernel", "MESSAGE": "ordinary kernel message"}) is None


def test_linux_collector_uses_fixed_read_only_journal_command(monkeypatch):
    fake = Mock(returncode=0, stdout="", stderr="")
    monkeypatch.setattr(MODULE.subprocess, "run", Mock(return_value=fake))
    assert MODULE.journal_records() == []
    args, kwargs = MODULE.subprocess.run.call_args
    assert args[0] == [
        "journalctl", "--since", "5 minutes ago", "--output=json",
        "--no-pager", "--quiet"
    ]
    assert kwargs["timeout"] == 15
    assert kwargs["capture_output"] is True


def test_linux_collector_payload_is_metadata_only(monkeypatch):
    captured = {}
    class Response:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *args): return False
    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["body"] = request.data.decode()
        captured["timeout"] = timeout
        return Response()
    monkeypatch.setattr(MODULE.urllib.request, "urlopen", fake_urlopen)
    MODULE.post_event({
        "event_id": "lnx-12345678", "source_id": "linux-test",
        "sector": "other", "asset_ref": "host-test",
        "event_type": "auth_failure", "occurred_at": "2026-12-18T00:00:00+00:00"
    }, "a" * 40, "b" * 40)
    assert captured["url"] == MODULE.ENDPOINT
    assert set(__import__("json").loads(captured["body"])) == {
        "event_id", "source_id", "sector", "asset_ref", "event_type", "occurred_at"
    }
    assert captured["timeout"] == 10


def test_linux_collector_does_not_contain_host_control_or_shell_execution():
    source = SCRIPT.read_text(encoding="utf-8")
    assert 'shell=True' not in source
    assert '["journalctl"' in source
    assert "os.system(" not in source
    assert "subprocess.Popen" not in source


def test_linux_auditd_reports_suspicious_web_service_account_execution_only():
    event = {
        "SYSLOG_IDENTIFIER": "auditd",
        "MESSAGE": 'type=SYSCALL key="aegis_web_exec" exe="/usr/bin/bash" comm="bash"',
    }
    assert MODULE.classify(event) == "web_server_process_anomaly"
    benign = {
        "SYSLOG_IDENTIFIER": "auditd",
        "MESSAGE": 'type=SYSCALL key="aegis_web_exec" exe="/usr/bin/php-fpm" comm="php-fpm"',
    }
    assert MODULE.classify(benign) is None


def test_linux_auditd_reports_identity_privilege_change_key():
    event = {
        "SYSLOG_IDENTIFIER": "auditd",
        "MESSAGE": 'type=SYSCALL key="aegis_identity_change" name="/etc/sudoers"',
    }
    assert MODULE.classify(event) == "identity_privilege_change"


def test_linux_auditd_reports_approved_critical_file_watch_key():
    event = {
        "SYSLOG_IDENTIFIER": "auditd",
        "MESSAGE": 'type=SYSCALL key="aegis_critical_file_watch" name="/etc/ssh/sshd_config"',
    }
    assert MODULE.classify(event) == "unauthorized_config_change"
