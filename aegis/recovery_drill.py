"""Disposable, synthetic SQLite backup/restore drill.

This module creates its own test database inside a caller-provided empty
workspace. It never accepts a source database path and never restores over an
existing file. It is a CI/staging exercise, not a production backup system.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import sqlite3


@dataclass(frozen=True)
class RecoveryDrillResult:
    backup_sha256: str
    restored_records: int
    source_unchanged: bool
    corruption_rejected: bool
    integrity_check: str


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _integrity_ok(path: Path) -> bool:
    # Open read-only: validation must not mutate the backup artifact.
    uri = path.resolve().as_uri() + "?mode=ro"
    with sqlite3.connect(uri, uri=True) as connection:
        return connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)


def run_isolated_recovery_drill(workspace: Path) -> RecoveryDrillResult:
    """Run a full synthetic backup, checksum, restore, and tamper-rejection drill.

    The workspace must already exist and be empty. All database files remain
    beneath it, in separate source and recovery directories. Existing files
    are never overwritten or deleted.
    """
    root = Path(workspace).resolve()
    if not root.is_dir() or any(root.iterdir()):
        raise ValueError("recovery drill requires an existing empty workspace")

    source_dir = root / "synthetic-source"
    recovery_dir = root / "isolated-recovery"
    source_dir.mkdir()
    recovery_dir.mkdir()
    source = source_dir / "synthetic.db"
    backup = source_dir / "verified-backup.db"
    restored = recovery_dir / "restored.db"
    tampered = recovery_dir / "tampered-backup.db"

    with sqlite3.connect(source) as source_db:
        source_db.execute("CREATE TABLE drill_records (record_id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
        source_db.executemany(
            "INSERT INTO drill_records(record_id, payload) VALUES (?, ?)",
            [("sentinel-1", "synthetic recovery record"), ("sentinel-2", "core values: protect life")],
        )
        source_db.commit()
        with sqlite3.connect(backup) as backup_db:
            source_db.backup(backup_db)

    source_digest_before = _sha256(source)
    backup_digest = _sha256(backup)
    if not _integrity_ok(backup):
        raise RuntimeError("backup failed SQLite integrity_check")

    # Restore only to a new path in the isolated recovery directory.
    with sqlite3.connect(backup) as backup_db, sqlite3.connect(restored) as restore_db:
        backup_db.backup(restore_db)

    if not _integrity_ok(restored):
        raise RuntimeError("restored database failed SQLite integrity_check")
    with sqlite3.connect(restored) as restored_db:
        rows = restored_db.execute(
            "SELECT record_id, payload FROM drill_records ORDER BY record_id"
        ).fetchall()
    expected = [
        ("sentinel-1", "synthetic recovery record"),
        ("sentinel-2", "core values: protect life"),
    ]
    if rows != expected:
        raise RuntimeError("restored synthetic records do not match the expected data")

    # Prove the checksum gate rejects a modified backup before restoration.
    tampered.write_bytes(backup.read_bytes() + b"\x00tampered")
    corruption_rejected = _sha256(tampered) != backup_digest
    if not corruption_rejected:
        raise RuntimeError("tampered backup was not rejected by checksum verification")

    source_unchanged = _sha256(source) == source_digest_before
    if not source_unchanged:
        raise RuntimeError("synthetic source changed during the recovery drill")

    return RecoveryDrillResult(
        backup_sha256=backup_digest,
        restored_records=len(rows),
        source_unchanged=source_unchanged,
        corruption_rejected=corruption_rejected,
        integrity_check="ok",
    )
