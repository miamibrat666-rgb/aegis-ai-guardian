import sqlite3

import pytest

from aegis.threat_knowledge import KnowledgeLedgerError, ThreatKnowledgeStore


def test_ledger_appends_and_verifies_chain(tmp_path):
    store = ThreatKnowledgeStore(tmp_path / "knowledge.sqlite3")
    first = store.append(
        event_type="observed", finding_id="CVE-2026-12345", source="CISA KEV",
        source_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        component="example-lib", confidence="high",
    )
    second = store.append(
        event_type="triaged", finding_id="CVE-2026-12345", source="OSV",
        component="example-lib", decision="needs_more_evidence", reviewer="security-reviewer",
    )
    result = store.verify()
    assert first["sequence"] == 1
    assert second["sequence"] == 2
    assert second["previous_hash"] == first["entry_hash"]
    assert result["valid"] is True
    assert result["verified_events"] == 2


def test_ledger_rejects_unreviewed_human_decision_and_untrusted_url(tmp_path):
    store = ThreatKnowledgeStore(tmp_path / "knowledge.sqlite3")
    with pytest.raises(KnowledgeLedgerError):
        store.append(event_type="disposition", finding_id="X-1", source="OSV",
                     decision="accepted")
    with pytest.raises(KnowledgeLedgerError):
        store.append(event_type="observed", finding_id="X-1", source="OSV",
                     source_url="http://example.com/advisory")
    with pytest.raises(KnowledgeLedgerError):
        store.append(event_type="observed", finding_id="X-1", source="OSV",
                     source_url="https://user:password@example.com/advisory")


def test_ledger_database_blocks_update_and_delete(tmp_path):
    path = tmp_path / "knowledge.sqlite3"
    store = ThreatKnowledgeStore(path)
    store.append(event_type="observed", finding_id="GHSA-1234", source="OSV")
    with sqlite3.connect(path) as db:
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("UPDATE threat_events SET source='forged' WHERE sequence=1")
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("DELETE FROM threat_events WHERE sequence=1")


def test_ledger_detects_tampering_after_database_triggers_are_removed(tmp_path):
    path = tmp_path / "knowledge.sqlite3"
    store = ThreatKnowledgeStore(path)
    store.append(event_type="observed", finding_id="CVE-2026-12345", source="CISA KEV")
    with sqlite3.connect(path) as db:
        db.execute("DROP TRIGGER threat_events_no_update")
        db.execute("UPDATE threat_events SET source='forged' WHERE sequence=1")
    result = store.verify()
    assert result["valid"] is False
    assert result["reason"] == "entry_hash_mismatch"


def test_ledger_rejects_bad_digests_and_unknown_event_types(tmp_path):
    store = ThreatKnowledgeStore(tmp_path / "knowledge.sqlite3")
    with pytest.raises(KnowledgeLedgerError):
        store.append(event_type="execute", finding_id="X-1", source="OSV")
    with pytest.raises(KnowledgeLedgerError):
        store.append(event_type="observed", finding_id="X-1", source="OSV",
                     evidence_digest="not-a-sha256")
