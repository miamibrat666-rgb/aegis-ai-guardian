"""Synthetic fault-injection test for the guarded AEGIS self-repair path.

This test runs only in pytest's temporary directory. It never contacts Render,
production APIs, networks, or operational-technology systems.
"""
import tempfile

from aegis import self_check


def test_storage_fault_is_detected_then_operator_repair_restores_check(monkeypatch, tmp_path):
    state_dir = tmp_path / "synthetic-aegis-state"
    original_named_temporary_file = tempfile.NamedTemporaryFile

    def injected_storage_fault(*args, **kwargs):
        raise OSError("synthetic fault: temporary file creation unavailable")

    monkeypatch.setattr(self_check.tempfile, "NamedTemporaryFile", injected_storage_fault)

    detected = self_check.run_self_check(str(state_dir), api_key_configured=True)
    statuses = {item["name"]: item["status"] for item in detected["checks"]}
    assert detected["overall"] == "attention_required"
    assert statuses["state_storage_writable"] == "fail"

    # Simulate the underlying transient fault clearing before approved repair.
    monkeypatch.setattr(
        self_check.tempfile, "NamedTemporaryFile", original_named_temporary_file
    )
    repaired = self_check.repair_state_storage(str(state_dir))
    verified = self_check.run_self_check(str(state_dir), api_key_configured=True)

    assert repaired["status"] == "repaired"
    assert verified["overall"] == "healthy"
    assert {item["name"]: item["status"] for item in verified["checks"]}[
        "state_storage_writable"
    ] == "pass"
