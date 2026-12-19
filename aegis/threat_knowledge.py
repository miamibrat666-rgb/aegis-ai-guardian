"""Append-only, tamper-evident local knowledge ledger for threat triage.

This stores provenance and human decisions, not raw feed payloads or secrets.
It is an opt-in local building block; it is not wired to the hosted API.
"""
from __future__ import annotations

from datetime import datetime, timezone
from contextlib import contextmanager
import hashlib
import hmac
import json
from pathlib import Path
import re
import sqlite3
from urllib.parse import urlsplit

CORE_VALUES_VERSION = "1"
GENESIS_HASH = "0" * 64
_CONFIDENCE = {"low", "medium", "high"}
_DECISIONS = {"unreviewed", "needs_more_evidence", "accepted", "rejected"}
_EVENT_TYPES = {"observed", "triaged", "tested", "disposition"}
_SHA256 = re.compile(r"^[a-f0-9]{64}$")


class KnowledgeLedgerError(ValueError):
    """Invalid or unverifiable knowledge-ledger input."""


def _text(value: str, field: str, limit: int, *, required: bool = False) -> str:
    if not isinstance(value, str):
        raise KnowledgeLedgerError(f"{field} must be text")
    value = value.strip()
    if required and not value:
        raise KnowledgeLedgerError(f"{field} is required")
    if len(value) > limit or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise KnowledgeLedgerError(f"{field} is invalid or too long")
    return value


def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


class ThreatKnowledgeStore:
    """SQLite append-only event ledger with a verifiable SHA-256 hash chain.

    Protect the database file with OS permissions and durable backups. Hash
    chaining detects edits/deletions when verified; it does not prevent a
    privileged attacker from replacing the entire database and is not a
    substitute for signed external checkpoints or immutable storage.
    """

    def __init__(self, path: str | Path):
        self.path = str(Path(path).expanduser())
        if not self.path or self.path == ":memory:":
            raise KnowledgeLedgerError("a file-backed database path is required for durable evidence")
        Path(self.path).expanduser().parent.mkdir(parents=True, exist_ok=True)
        with self._database() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS threat_events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL CHECK(event_type IN ('observed','triaged','tested','disposition')),
                    finding_id TEXT NOT NULL,
                    source TEXT NOT NULL,
                    source_url TEXT NOT NULL,
                    component TEXT NOT NULL,
                    affected_versions TEXT NOT NULL,
                    confidence TEXT NOT NULL CHECK(confidence IN ('low','medium','high')),
                    decision TEXT NOT NULL CHECK(decision IN ('unreviewed','needs_more_evidence','accepted','rejected')),
                    reviewer TEXT NOT NULL,
                    evidence_digest TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    core_values_version TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL UNIQUE
                );
                CREATE TRIGGER IF NOT EXISTS threat_events_no_update
                BEFORE UPDATE ON threat_events BEGIN
                    SELECT RAISE(ABORT, 'threat knowledge events are append-only');
                END;
                CREATE TRIGGER IF NOT EXISTS threat_events_no_delete
                BEFORE DELETE ON threat_events BEGIN
                    SELECT RAISE(ABORT, 'threat knowledge events are append-only');
                END;
                """
            )

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=5000")
        return db

    @contextmanager
    def _database(self):
        db = self._connect()
        try:
            with db:
                yield db
        finally:
            db.close()

    def append(
        self,
        *,
        event_type: str,
        finding_id: str,
        source: str,
        source_url: str = "",
        component: str = "",
        affected_versions: str = "",
        confidence: str = "low",
        decision: str = "unreviewed",
        reviewer: str = "",
        evidence_digest: str = "",
    ) -> dict:
        """Append one sourced event. Human decisions require a reviewer identity."""
        if event_type not in _EVENT_TYPES:
            raise KnowledgeLedgerError("unsupported event_type")
        if confidence not in _CONFIDENCE:
            raise KnowledgeLedgerError("unsupported confidence")
        if decision not in _DECISIONS:
            raise KnowledgeLedgerError("unsupported decision")
        finding_id = _text(finding_id, "finding_id", 120, required=True)
        source = _text(source, "source", 120, required=True)
        source_url = _text(source_url, "source_url", 500)
        component = _text(component, "component", 160)
        affected_versions = _text(affected_versions, "affected_versions", 240)
        reviewer = _text(reviewer, "reviewer", 120)
        evidence_digest = _text(evidence_digest, "evidence_digest", 64)
        if source_url:
            parsed = urlsplit(source_url)
            if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
                raise KnowledgeLedgerError("source_url must be an HTTPS URL without embedded credentials")
        if evidence_digest and not _SHA256.fullmatch(evidence_digest):
            raise KnowledgeLedgerError("evidence_digest must be a lowercase SHA-256 hex digest")
        if decision != "unreviewed" and not reviewer:
            raise KnowledgeLedgerError("a human reviewer is required for a triage decision")

        payload = {
            "event_type": event_type,
            "finding_id": finding_id,
            "source": source,
            "source_url": source_url,
            "component": component,
            "affected_versions": affected_versions,
            "confidence": confidence,
            "decision": decision,
            "reviewer": reviewer,
            "evidence_digest": evidence_digest,
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "core_values_version": CORE_VALUES_VERSION,
        }
        with self._database() as db:
            db.execute("BEGIN IMMEDIATE")
            previous = db.execute(
                "SELECT entry_hash FROM threat_events ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            previous_hash = previous["entry_hash"] if previous else GENESIS_HASH
            entry_hash = hashlib.sha256(previous_hash.encode("ascii") + _canonical(payload)).hexdigest()
            db.execute(
                """
                INSERT INTO threat_events (
                    event_type, finding_id, source, source_url, component,
                    affected_versions, confidence, decision, reviewer,
                    evidence_digest, observed_at, core_values_version,
                    previous_hash, entry_hash
                ) VALUES (
                    :event_type, :finding_id, :source, :source_url, :component,
                    :affected_versions, :confidence, :decision, :reviewer,
                    :evidence_digest, :observed_at, :core_values_version,
                    :previous_hash, :entry_hash
                )
                """,
                {**payload, "previous_hash": previous_hash, "entry_hash": entry_hash},
            )
            sequence = db.execute("SELECT last_insert_rowid()").fetchone()[0]
            db.commit()
        return {"sequence": sequence, **payload, "previous_hash": previous_hash, "entry_hash": entry_hash}

    def verify(self) -> dict:
        """Verify sequence continuity and every link; return no sensitive payload."""
        with self._database() as db:
            rows = db.execute("SELECT * FROM threat_events ORDER BY sequence").fetchall()
        previous_hash = GENESIS_HASH
        expected_sequence = 1
        for row in rows:
            if row["sequence"] != expected_sequence or row["previous_hash"] != previous_hash:
                return {"valid": False, "verified_events": expected_sequence - 1, "reason": "chain_link_or_sequence_mismatch"}
            payload = {key: row[key] for key in (
                "event_type", "finding_id", "source", "source_url", "component",
                "affected_versions", "confidence", "decision", "reviewer",
                "evidence_digest", "observed_at", "core_values_version",
            )}
            expected_hash = hashlib.sha256(previous_hash.encode("ascii") + _canonical(payload)).hexdigest()
            if not hmac_safe_equal(row["entry_hash"], expected_hash):
                return {"valid": False, "verified_events": expected_sequence - 1, "reason": "entry_hash_mismatch"}
            previous_hash = row["entry_hash"]
            expected_sequence += 1
        return {"valid": True, "verified_events": len(rows), "head_hash": previous_hash}


def hmac_safe_equal(left: str, right: str) -> bool:
    """Constant-time comparison for fixed-length hexadecimal chain values."""
    return hmac.compare_digest(left, right)
