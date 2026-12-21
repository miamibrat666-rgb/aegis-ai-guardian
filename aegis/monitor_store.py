"""Transactional SQLite persistence primitives for isolated AEGIS tests.

Not connected to the live API. Use only on a verified persistent local disk for
a single instance; multi-instance deployments require a shared transactional DB.
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path


class MonitorStoreError(RuntimeError):
    pass


class DurableMonitorStore:
    def __init__(self, database_path: str, *, nonce_retention_seconds: int = 172800):
        if not database_path or database_path == ":memory:":
            raise ValueError("a persistent database path is required")
        if nonce_retention_seconds < 86400:
            raise ValueError("nonce retention must cover the maximum accepted message age")
        self.path = Path(database_path)
        if not self.path.parent.exists():
            raise ValueError("database parent directory must already exist")
        self.nonce_retention_seconds = nonce_retention_seconds
        self._initialize()

    def _connect(self):
        try:
            conn = sqlite3.connect(str(self.path), timeout=5, isolation_level=None)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("PRAGMA foreign_keys=ON")
            return conn
        except (sqlite3.Error, OSError) as exc:
            raise MonitorStoreError("monitor storage unavailable") from exc

    def _initialize(self):
        try:
            with self._connect() as conn:
                conn.executescript("""
                    CREATE TABLE IF NOT EXISTS monitor_events (
                        source_id TEXT NOT NULL,
                        event_id TEXT NOT NULL,
                        event_json TEXT NOT NULL,
                        created_at INTEGER NOT NULL,
                        PRIMARY KEY (source_id, event_id)
                    );
                    CREATE TABLE IF NOT EXISTS monitor_alerts (
                        alert_id TEXT PRIMARY KEY,
                        source_id TEXT NOT NULL,
                        alert_json TEXT NOT NULL,
                        created_at INTEGER NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_alerts_source_created
                    ON monitor_alerts(source_id, created_at);
                    CREATE TABLE IF NOT EXISTS replay_nonces (
                        key_id TEXT NOT NULL,
                        nonce TEXT NOT NULL,
                        expires_at INTEGER NOT NULL,
                        PRIMARY KEY (key_id, nonce)
                    );
                    CREATE INDEX IF NOT EXISTS idx_nonce_expiry ON replay_nonces(expires_at);
                    CREATE TABLE IF NOT EXISTS rate_windows (
                        identity TEXT NOT NULL,
                        window_start INTEGER NOT NULL,
                        hits INTEGER NOT NULL,
                        PRIMARY KEY (identity, window_start)
                    );
                """)
            try:
                self.path.chmod(0o600)
            except OSError as exc:
                raise MonitorStoreError("cannot secure monitor database permissions") from exc
        except sqlite3.Error as exc:
            raise MonitorStoreError("cannot initialize monitor storage") from exc

    def record_event(self, source_id: str, event_id: str, event: dict,
                     alert: dict | None = None, *, now: int | None = None) -> bool:
        if not source_id or not event_id or not isinstance(event, dict):
            raise ValueError("source, event ID, and event object are required")
        now = int(time.time()) if now is None else int(now)
        event_json = json.dumps(event, sort_keys=True, separators=(",", ":"), allow_nan=False)
        alert_json = None
        if alert is not None:
            if not isinstance(alert, dict) or not alert.get("alert_id"):
                raise ValueError("alert must be an object with alert_id")
            alert_json = json.dumps(alert, sort_keys=True, separators=(",", ":"), allow_nan=False)
        try:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                cur = conn.execute(
                    "INSERT OR IGNORE INTO monitor_events VALUES (?, ?, ?, ?)",
                    (source_id, event_id, event_json, now),
                )
                if cur.rowcount == 0:
                    conn.rollback()
                    return False
                if alert_json is not None:
                    conn.execute(
                        "INSERT INTO monitor_alerts VALUES (?, ?, ?, ?)",
                        (alert["alert_id"], source_id, alert_json, now),
                    )
                conn.commit()
                return True
        except (sqlite3.Error, OSError, TypeError, ValueError) as exc:
            raise MonitorStoreError("event persistence failed") from exc

    def list_alerts(self, source_id: str, *, limit: int = 100) -> list[dict]:
        if not source_id or not 1 <= limit <= 100:
            raise ValueError("source ID and limit from 1 to 100 are required")
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT alert_json FROM monitor_alerts WHERE source_id = ? "
                    "ORDER BY created_at DESC LIMIT ?", (source_id, limit)
                ).fetchall()
            return [json.loads(row[0]) for row in rows]
        except (sqlite3.Error, OSError, json.JSONDecodeError) as exc:
            raise MonitorStoreError("alert retrieval failed") from exc

    def consume_nonce(self, key_id: str, nonce: str, *, now: int | None = None) -> bool:
        if not key_id or not nonce or len(key_id) > 128 or len(nonce) > 256:
            raise ValueError("valid key ID and nonce are required")
        now = int(time.time()) if now is None else int(now)
        try:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM replay_nonces WHERE expires_at <= ?", (now,))
                try:
                    conn.execute(
                        "INSERT INTO replay_nonces VALUES (?, ?, ?)",
                        (key_id, nonce, now + self.nonce_retention_seconds),
                    )
                except sqlite3.IntegrityError:
                    conn.rollback()
                    return False
                conn.commit()
                return True
        except (sqlite3.Error, OSError) as exc:
            raise MonitorStoreError("replay ledger unavailable") from exc

    def allow_rate_hit(self, identity: str, *, limit: int = 60, window_seconds: int = 60,
                       now: int | None = None) -> bool:
        if not identity or limit < 1 or window_seconds < 1:
            raise ValueError("valid identity, limit, and window are required")
        now = int(time.time()) if now is None else int(now)
        start = now - (now % window_seconds)
        try:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "INSERT INTO rate_windows VALUES (?, ?, 0) "
                    "ON CONFLICT(identity, window_start) DO NOTHING", (identity, start)
                )
                cur = conn.execute(
                    "UPDATE rate_windows SET hits = hits + 1 "
                    "WHERE identity = ? AND window_start = ? AND hits < ?",
                    (identity, start, limit),
                )
                conn.execute("DELETE FROM rate_windows WHERE window_start < ?",
                             (start - window_seconds * 2,))
                conn.commit()
                return cur.rowcount == 1
        except (sqlite3.Error, OSError) as exc:
            raise MonitorStoreError("shared rate limiter unavailable") from exc
