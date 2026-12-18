"""Unit tests for durable federation storage without a live database."""
import psycopg

from aegis.federation_storage import PostgresFederationStore


class FakeConnection:
    def __init__(self, rows=None, one=None, fail_on_insert=False):
        self.rows = rows or []
        self.one = one or {"total": 3}
        self.fail_on_insert = fail_on_insert
        self.statements = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, query, params=None):
        self.statements.append((query, params))
        if self.fail_on_insert and query.lstrip().startswith("INSERT INTO aegis_seen_nonces"):
            raise psycopg.errors.UniqueViolation("duplicate nonce")
        return self

    def fetchall(self):
        return self.rows

    def fetchone(self):
        return self.one


def make_store(monkeypatch, connection):
    store = PostgresFederationStore("postgresql://unit-test")
    monkeypatch.setattr(store, "ensure_schema", lambda: None)
    monkeypatch.setattr(store, "_connect", lambda: connection)
    return store


def test_consume_nonce_inserts_once(monkeypatch):
    connection = FakeConnection()
    store = make_store(monkeypatch, connection)

    assert store.consume_nonce("pilot-node", "nonce-123456789012", 600) is True
    assert len(connection.statements) == 2
    assert connection.statements[0][0].startswith("DELETE FROM aegis_seen_nonces")
    assert connection.statements[1][0].startswith("INSERT INTO aegis_seen_nonces")


def test_consume_nonce_rejects_duplicate(monkeypatch):
    connection = FakeConnection(fail_on_insert=True)
    store = make_store(monkeypatch, connection)

    assert store.consume_nonce("pilot-node", "nonce-123456789012", 600) is False


def test_list_advisories_returns_oldest_first_after_database_query(monkeypatch):
    rows = [
        {"advisory_id": "new", "received_at": 20, "recommended_actions": ["check"]},
        {"advisory_id": "old", "received_at": 10, "recommended_actions": None},
    ]
    connection = FakeConnection(rows=rows)
    store = make_store(monkeypatch, connection)

    result = store.list_advisories(since=0, limit=10, now=30)

    assert [item["advisory_id"] for item in result] == ["old", "new"]
    assert result[0]["recommended_actions"] == []


def test_active_count_returns_database_count(monkeypatch):
    connection = FakeConnection(one={"total": 7})
    store = make_store(monkeypatch, connection)

    assert store.active_count(now=30) == 7
