"""PostgreSQL-backed persistence for the cooperative advisory pilot.

The coordinator remains usable in local tests without DATABASE_URL. When
DATABASE_URL is configured, all advisories and replay nonces use PostgreSQL.
"""
import os
import threading
import time
import uuid
from typing import Any

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb


_SCHEMA_LOCK = threading.Lock()
_SCHEMA_READY = False


class PostgresFederationStore:
    def __init__(self, database_url: str | None = None):
        self.database_url = database_url or os.getenv("DATABASE_URL", "")
        if not self.database_url:
            raise ValueError("DATABASE_URL is required for PostgreSQL storage.")

    def _connect(self):
        return psycopg.connect(self.database_url, connect_timeout=5, row_factory=dict_row)

    def ensure_schema(self) -> None:
        global _SCHEMA_READY
        if _SCHEMA_READY:
            return
        with _SCHEMA_LOCK:
            if _SCHEMA_READY:
                return
            with self._connect() as conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS aegis_advisories (
                        advisory_id UUID PRIMARY KEY,
                        source_node VARCHAR(80) NOT NULL,
                        category VARCHAR(32) NOT NULL,
                        confidence DOUBLE PRECISION NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
                        scope VARCHAR(160) NOT NULL,
                        summary VARCHAR(500) NOT NULL,
                        issued_at BIGINT NOT NULL,
                        expires_at BIGINT NOT NULL,
                        evidence_ref VARCHAR(160),
                        recommended_actions JSONB NOT NULL DEFAULT '[]'::jsonb,
                        status VARCHAR(24) NOT NULL DEFAULT 'unverified',
                        received_at BIGINT NOT NULL
                    )
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS aegis_advisories_expiry_received_idx
                    ON aegis_advisories (expires_at, received_at)
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS aegis_seen_nonces (
                        node_id VARCHAR(80) NOT NULL,
                        nonce VARCHAR(128) NOT NULL,
                        expires_at BIGINT NOT NULL,
                        PRIMARY KEY (node_id, nonce)
                    )
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS aegis_seen_nonces_expiry_idx
                    ON aegis_seen_nonces (expires_at)
                """)
            _SCHEMA_READY = True

    def consume_nonce(self, node_id: str, nonce: str, ttl_seconds: int) -> bool:
        self.ensure_schema()
        now = int(time.time())
        try:
            with self._connect() as conn:
                conn.execute("DELETE FROM aegis_seen_nonces WHERE expires_at <= %s", (now,))
                conn.execute(
                    "INSERT INTO aegis_seen_nonces (node_id, nonce, expires_at) VALUES (%s, %s, %s)",
                    (node_id, nonce, now + ttl_seconds),
                )
            return True
        except psycopg.errors.UniqueViolation:
            return False

    def save_advisory(self, record: dict[str, Any]) -> None:
        self.ensure_schema()
        with self._connect() as conn:
            # Retain expired advisories briefly for operational review, then purge.
            conn.execute(
                "DELETE FROM aegis_advisories WHERE expires_at < %s",
                (int(time.time()) - 7 * 24 * 60 * 60,),
            )
            conn.execute("""
                INSERT INTO aegis_advisories (
                    advisory_id, source_node, category, confidence, scope, summary,
                    issued_at, expires_at, evidence_ref, recommended_actions, status, received_at
                ) VALUES (
                    %(advisory_id)s, %(source_node)s, %(category)s, %(confidence)s, %(scope)s,
                    %(summary)s, %(issued_at)s, %(expires_at)s, %(evidence_ref)s,
                    %(recommended_actions)s, %(status)s, %(received_at)s
                )
            """, {**record, "advisory_id": uuid.UUID(record["advisory_id"]), "recommended_actions": Jsonb(record["recommended_actions"])})

    def list_advisories(self, since: int, limit: int, now: int) -> list[dict[str, Any]]:
        self.ensure_schema()
        with self._connect() as conn:
            rows = conn.execute("""
                SELECT advisory_id::text AS advisory_id, source_node, category, confidence,
                       scope, summary, issued_at, expires_at, evidence_ref,
                       recommended_actions, status, received_at
                FROM aegis_advisories
                WHERE expires_at > %s AND received_at > %s
                ORDER BY received_at DESC, advisory_id DESC
                LIMIT %s
            """, (now, since, limit)).fetchall()
        for row in rows:
            if not isinstance(row["recommended_actions"], list):
                row["recommended_actions"] = []
        return list(reversed(rows))

    def active_count(self, now: int) -> int:
        self.ensure_schema()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT count(*) AS total FROM aegis_advisories WHERE expires_at > %s",
                (now,),
            ).fetchone()
        return int(row["total"])
