import json

import pytest

from scripts.archive_threat_watch import ArchiveError, archive_report, verify_ledger


def test_archive_persists_report_and_verifiable_chain(tmp_path, monkeypatch):
    import scripts.archive_threat_watch as archive

    monkeypatch.setattr(archive, "ROOT", tmp_path)
    monkeypatch.setattr(archive, "REPORTS", tmp_path / "data" / "threat-watch-reports")
    monkeypatch.setattr(archive, "LEDGER", tmp_path / "data" / "threat-watch-ledger.jsonl")

    first = archive.archive_report("# report one\n", "123", "1")
    second = archive.archive_report("# report two\n", "124", "1")

    assert first["archived"] is True
    assert second["sequence"] == 2
    head, count = archive.verify_ledger()
    assert count == 2
    assert head == second["entry_hash"]


def test_archive_is_idempotent_for_same_workflow_run(tmp_path, monkeypatch):
    import scripts.archive_threat_watch as archive

    monkeypatch.setattr(archive, "ROOT", tmp_path)
    monkeypatch.setattr(archive, "REPORTS", tmp_path / "data" / "threat-watch-reports")
    monkeypatch.setattr(archive, "LEDGER", tmp_path / "data" / "threat-watch-ledger.jsonl")

    archive.archive_report("# stable\n", "123", "1")
    again = archive.archive_report("# stable\n", "123", "1")
    assert again["archived"] is False
    assert archive.verify_ledger()[1] == 1


def test_archive_rejects_overwrite_and_tampering(tmp_path, monkeypatch):
    import scripts.archive_threat_watch as archive

    monkeypatch.setattr(archive, "ROOT", tmp_path)
    monkeypatch.setattr(archive, "REPORTS", tmp_path / "data" / "threat-watch-reports")
    monkeypatch.setattr(archive, "LEDGER", tmp_path / "data" / "threat-watch-ledger.jsonl")

    archive.archive_report("# original\n", "123", "1")
    with pytest.raises(ArchiveError):
        archive.archive_report("# changed\n", "123", "1")

    records = archive.LEDGER.read_text(encoding="utf-8").splitlines()
    item = json.loads(records[0])
    item["payload"]["review_status"] = "accepted"
    archive.LEDGER.write_text(json.dumps(item) + "\n", encoding="utf-8")
    with pytest.raises(ArchiveError):
        verify_ledger(archive.LEDGER)
