import sqlite3
import threading

import pytest

from aegis.credential_store import CredentialStore, CredentialStoreError
from aegis.monitor_store import DurableMonitorStore, MonitorStoreError


def test_credentials_are_scoped_and_revocable_after_restart(tmp_path):
    path = tmp_path / "credentials.db"
    store = CredentialStore(str(path))
    token = store.issue("client-a", ["inspect:submit"], now=100)
    assert store.authorize(token, "inspect:submit", now=101) == "client-a"
    assert store.authorize(token, "monitor:alerts:read", now=101) is None
    reopened = CredentialStore(str(path))
    assert reopened.authorize(token, "inspect:submit", now=102) == "client-a"
    assert reopened.revoke("client-a", now=103)
    assert CredentialStore(str(path)).authorize(token, "inspect:submit", now=104) is None


def test_credentials_expire_and_duplicate_client_is_rejected(tmp_path):
    store = CredentialStore(str(tmp_path / "credentials.db"))
    token = store.issue("client-a", ["read"], expires_at=200, now=100)
    assert store.authorize(token, "read", now=200) is None
    with pytest.raises(ValueError):
        store.issue("client-a", ["read"], now=100)


def test_credential_database_does_not_store_plaintext_token(tmp_path):
    path = tmp_path / "credentials.db"
    token = CredentialStore(str(path)).issue("client-a", ["read"], now=100)
    with sqlite3.connect(path) as conn:
        stored = conn.execute("SELECT token_digest FROM credentials").fetchone()[0]
    assert token not in stored
    assert len(stored) == 64


def test_credential_storage_requires_persistent_path(tmp_path):
    with pytest.raises(ValueError):
        CredentialStore(":memory:")


def test_monitor_events_and_alerts_survive_restart_and_are_source_scoped(tmp_path):
    path = tmp_path / "monitor.db"
    store = DurableMonitorStore(str(path))
    event = {"event_id": "e-12345678", "kind": "malware"}
    alert = {"alert_id": "a-12345678", "severity": "HIGH"}
    assert store.record_event("source-a", "e-12345678", event, alert, now=100)
    assert not store.record_event("source-a", "e-12345678", event, alert, now=101)
    reopened = DurableMonitorStore(str(path))
    assert reopened.list_alerts("source-a") == [alert]
    assert reopened.list_alerts("source-b") == []


def test_nonce_consumption_is_persistent_and_atomic_under_race(tmp_path):
    store = DurableMonitorStore(str(tmp_path / "monitor.db"))
    barrier = threading.Barrier(8)
    results = []
    lock = threading.Lock()

    def worker():
        barrier.wait()
        result = store.consume_nonce("key-1", "nonce-1", now=100)
        with lock:
            results.append(result)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results.count(True) == 1
    assert results.count(False) == 7
    assert not DurableMonitorStore(str(tmp_path / "monitor.db")).consume_nonce(
        "key-1", "nonce-1", now=101
    )


def test_nonce_key_ids_are_separate_and_expire(tmp_path):
    store = DurableMonitorStore(str(tmp_path / "monitor.db"), nonce_retention_seconds=86400)
    assert store.consume_nonce("key-a", "nonce", now=100)
    assert store.consume_nonce("key-b", "nonce", now=100)
    assert not store.consume_nonce("key-a", "nonce", now=101)
    assert store.consume_nonce("key-a", "nonce", now=86500)


def test_shared_rate_window_enforces_limit(tmp_path):
    store = DurableMonitorStore(str(tmp_path / "monitor.db"))
    assert store.allow_rate_hit("client-a", limit=2, now=120)
    assert store.allow_rate_hit("client-a", limit=2, now=121)
    assert not store.allow_rate_hit("client-a", limit=2, now=122)
    assert store.allow_rate_hit("client-b", limit=2, now=122)


def test_storage_requires_persistent_path_and_sufficient_nonce_retention(tmp_path):
    with pytest.raises(ValueError):
        DurableMonitorStore(":memory:")
    with pytest.raises(ValueError):
        DurableMonitorStore(str(tmp_path / "x.db"), nonce_retention_seconds=100)
