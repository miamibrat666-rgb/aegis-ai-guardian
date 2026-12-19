"""Isolated SQLite-backed client credential registry.

This module is not wired into the production API. Credentials are high-entropy
random bearer tokens; only SHA-256 digests are stored. Never log issued tokens.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Iterable


class CredentialStoreError(RuntimeError):
    pass


class CredentialStore:
    def __init__(self, database_path: str):
        if not database_path or database_path == ":memory:":
            raise ValueError("a persistent database path is required")
        self.path = Path(database_path)
        if not self.path.parent.exists():
            raise ValueError("database parent directory must already exist")
        self._initialize()

    def _connect(self):
        try:
            conn = sqlite3.connect(str(self.path), timeout=5, isolation_level=None)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("PRAGMA foreign_keys=ON")
            return conn
        except (sqlite3.Error, OSError) as exc:
            raise CredentialStoreError("credential storage unavailable") from exc

    def _initialize(self):
        try:
            with self._connect() as conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS credentials (
                        client_id TEXT PRIMARY KEY,
                        token_digest TEXT NOT NULL UNIQUE,
                        scopes_json TEXT NOT NULL,
                        created_at INTEGER NOT NULL,
                        expires_at INTEGER,
                        revoked_at INTEGER
                    )
                """)
            try:
                self.path.chmod(0o600)
            except OSError as exc:
                raise CredentialStoreError("cannot secure credential database permissions") from exc
        except sqlite3.Error as exc:
            raise CredentialStoreError("cannot initialize credential storage") from exc

    @staticmethod
    def _digest(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def issue(self, client_id: str, scopes: Iterable[str], *, expires_at: int | None = None,
              now: int | None = None) -> str:
        scope_set = sorted(set(scopes))
        if not client_id or len(client_id) > 128 or not scope_set or any(
            not isinstance(s, str) or not s or len(s) > 128 for s in scope_set
        ):
            raise ValueError("valid client ID and non-empty scopes are required")
        now = int(time.time()) if now is None else int(now)
        if expires_at is not None and expires_at <= now:
            raise ValueError("expiry must be in the future")
        token = secrets.token_urlsafe(32)
        try:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "INSERT INTO credentials VALUES (?, ?, ?, ?, ?, NULL)",
                    (client_id, self._digest(token), json.dumps(scope_set), now, expires_at),
                )
                conn.commit()
        except sqlite3.IntegrityError as exc:
            raise ValueError("client ID already exists") from exc
        except (sqlite3.Error, OSError) as exc:
            raise CredentialStoreError("credential issuance failed") from exc
        return token

    def authorize(self, token: str, required_scope: str, *, now: int | None = None) -> str | None:
        if not isinstance(token, str) or not token or not isinstance(required_scope, str):
            return None
        now = int(time.time()) if now is None else int(now)
        try:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT client_id, token_digest, scopes_json, expires_at, revoked_at "
                    "FROM credentials WHERE token_digest = ?",
                    (self._digest(token),),
                ).fetchone()
        except (sqlite3.Error, OSError) as exc:
            raise CredentialStoreError("credential verification unavailable") from exc
        if row is None:
            return None
        client_id, stored_digest, scopes_json, expires_at, revoked_at = row
        if not hmac.compare_digest(stored_digest, self._digest(token)):
            return None
        if revoked_at is not None or (expires_at is not None and now >= expires_at):
            return None
        try:
            scopes = json.loads(scopes_json)
        except (TypeError, json.JSONDecodeError):
            raise CredentialStoreError("credential record is corrupt")
        return client_id if required_scope in scopes else None

    def revoke(self, client_id: str, *, now: int | None = None) -> bool:
        now = int(time.time()) if now is None else int(now)
        try:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                cur = conn.execute(
                    "UPDATE credentials SET revoked_at = ? WHERE client_id = ? AND revoked_at IS NULL",
                    (now, client_id),
                )
                conn.commit()
                return cur.rowcount == 1
        except (sqlite3.Error, OSError) as exc:
            raise CredentialStoreError("credential revocation failed") from exc
