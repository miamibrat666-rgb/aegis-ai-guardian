import os
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

from aegis import api
from aegis.self_check import run_self_check, repair_state_storage


def test_self_check_reports_storage_and_key_without_values(tmp_path):
    result = run_self_check(str(tmp_path / "state"), True)
    assert result["overall"] == "healthy"
    assert {item["name"]: item["status"] for item in result["checks"]}["api_key_configured"] == "pass"
    assert "secret" not in str(result).lower()


def test_self_check_flags_missing_key(tmp_path):
    result = run_self_check(str(tmp_path / "state"), False)
    assert result["overall"] == "attention_required"


def test_repair_only_ensures_storage(tmp_path):
    result = repair_state_storage(str(tmp_path / "state"))
    assert result["status"] == "repaired"
    assert Path(result["path"]).is_dir()
    assert set(result) == {"action", "status", "path", "completed_at"}


def test_api_self_check_requires_auth(monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "a" * 40)
    client = TestClient(api.app)
    response = client.get("/v1/self-check")
    assert response.status_code == 401
    response = client.get("/v1/self-check", headers={"Authorization": "Bearer " + "a" * 40})
    assert response.status_code == 200
    assert "api_key_configured" in str(response.json())


def test_api_self_repair_requires_two_distinct_approvers(monkeypatch, tmp_path):
    monkeypatch.setenv("AEGIS_API_KEY", "a" * 40)
    monkeypatch.setenv("AEGIS_REPAIR_APPROVER_ONE_TOKEN", "b" * 40)
    monkeypatch.setenv("AEGIS_REPAIR_APPROVER_TWO_TOKEN", "c" * 40)
    monkeypatch.setenv("AEGIS_STATE_DIR", str(tmp_path / "runtime"))
    client = TestClient(api.app)
    headers = {"Authorization": "Bearer " + "a" * 40}
    denied = client.post("/v1/self-repair", json={"confirm": True}, headers=headers)
    assert denied.status_code == 403
    one_approver = client.post(
        "/v1/self-repair",
        json={"confirm": True},
        headers={**headers, "X-AEGIS-Repair-Approver-One": "b" * 40},
    )
    assert one_approver.status_code == 403
    approved = client.post(
        "/v1/self-repair",
        json={"confirm": True},
        headers={
            **headers,
            "X-AEGIS-Repair-Approver-One": "b" * 40,
            "X-AEGIS-Repair-Approver-Two": "c" * 40,
        },
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "repaired"
