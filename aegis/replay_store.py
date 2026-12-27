"""Durable, single-instance SQLite replay ledger for authenticated messages.

This store must live on a verified persistent local disk. It is not a
multi-instance/shared-network database and must not be used on ephemeral storage.
Call consume only after verify_message has authenticated the envelope.
"""
from __future__ import annotations

import re
import sqlite3
import time
from pathlib import Path
from typing import Union

MAX_CLOCK_SKEW_SECONDS = 86_400
DEFAULT_RETENTION_SECONDS = 172_800
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{22,128}$")


class ReplayStoreError(RuntimeError):
    """Raised when replay state cannot be safely persisted."""


class SQLiteReplayStore:
    """Atomic replay ledger for one service instance on persistent local storage."""

    def __init__(
        self,
        database_path: Union[str, Path],
        *,
        retention_seconds: int = DEFAULT_RETENTION_SECONDS,
        busy_timeout_ms: int = 5_000,
    ) -> None:
        if not isinstance(database_path, (str, Path)) or not str(database_path).strip():
            raise ValueError("A persistent database path is required.")
        if str(database_path) == ":memory:":
            raise ValueError("In-memory SQLite is not durable and is not supported.")
        if (isinstance(retention_seconds, bool) or not isinstance(retention_seconds, int)
                or retention_seconds <= MAX_CLOCK_SKEW_SECONDS):
            raise ValueError("Retention must exceed the maximum accepted message clock skew.")
        if (isinstance(busy_timeout_ms, bool) or not isinstance(busy_timeout_ms, int)
                or not 100 <= busy_timeout_ms <= 60_000):
            raise ValueError("SQLite busy timeout must be between 100 and 60000 ms.")
        self.database_path = str(database_path)
        self.retention_seconds = retention_seconds
        self.busy_timeout_ms = busy_timeout_ms
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        try:
            connection = sqlite3.connect(
                self.database_path,
                timeout=self.busy_timeout_ms / 1000,
                isolation_level=None,
            )
            connection.execute(f"PRAGMA busy_timeout = {self.busy_timeout_ms}")
            connection.execute("PRAGMA foreign_keys = ON")
            return connection
        except sqlite3.Error as exc:
            raise ReplayStoreError("Replay storage is unavailable.") from exc

    def _initialize(self) -> None:
        connection = self._connect()
        try:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS consumed_nonces (
                    key_id TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    consumed_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    PRIMARY KEY (key_id, nonce)
                ) WITHOUT ROWID
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_consumed_nonces_expiry "
                "ON consumed_nonces (expires_at)"
            )
        except sqlite3.Error as exc:
            raise ReplayStoreError("Replay storage initialization failed.") from exc
        finally:
            connection.close()

    def consume(self, key_id: str, nonce: str, *, now: int | None = None) -> bool:
        """Atomically record a nonce; True means first use, False means replay."""
        if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
            raise ValueError("Invalid key identifier.")
        if not isinstance(nonce, str) or not _NONCE_RE.fullmatch(nonce):
            raise ValueError("Invalid nonce.")
        current = int(time.time()) if now is None else now
        if (isinstance(current, bool) or not isinstance(current, int)
                or current <= 0 or current > (2**53 - 1)):
            raise ValueError("Invalid replay-ledger timestamp.")

        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "DELETE FROM consumed_nonces WHERE expires_at <= ?", (current,)
            )
            try:
                connection.execute(
                    "INSERT INTO consumed_nonces "
                    "(key_id, nonce, consumed_at, expires_at) VALUES (?, ?, ?, ?)",
                    (key_id, nonce, current, current + self.retention_seconds),
                )
            except sqlite3.IntegrityError:
                connection.rollback()
                return False
            connection.commit()
            return True
        except sqlite3.Error as exc:
            try:
                connection.rollback()
            except sqlite3.Error:
                pass
            raise ReplayStoreError("Replay state could not be safely committed.") from exc
        finally:
            connection.close()
