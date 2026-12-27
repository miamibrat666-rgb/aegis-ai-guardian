from concurrent.futures import ThreadPoolExecutor

import pytest

from aegis.replay_store import ReplayStoreError, SQLiteReplayStore


NONCE = "0123456789abcdefghijklmn"


def test_nonce_survives_store_recreation(tmp_path):
    path = tmp_path / "replay.sqlite3"
    first = SQLiteReplayStore(path)
    assert first.consume("node-a", NONCE, now=1_800_000_000) is True

    restarted = SQLiteReplayStore(path)
    assert restarted.consume("node-a", NONCE, now=1_800_000_001) is False


def test_same_nonce_is_scoped_by_key_id(tmp_path):
    store = SQLiteReplayStore(tmp_path / "replay.sqlite3")
    assert store.consume("node-a", NONCE, now=1_800_000_000) is True
    assert store.consume("node-b", NONCE, now=1_800_000_000) is True
    assert store.consume("node-a", NONCE, now=1_800_000_001) is False


def test_concurrent_duplicate_consumption_accepts_exactly_one(tmp_path):
    store = SQLiteReplayStore(tmp_path / "replay.sqlite3")

    def consume(_):
        return store.consume("node-a", NONCE, now=1_800_000_000)

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(consume, range(24)))

    assert results.count(True) == 1
    assert results.count(False) == 23


def test_expired_nonce_can_be_reused_only_after_retention_window(tmp_path):
    store = SQLiteReplayStore(tmp_path / "replay.sqlite3", retention_seconds=172_800)
    assert store.consume("node-a", NONCE, now=1_800_000_000) is True
    assert store.consume("node-a", NONCE, now=1_800_172_799) is False
    assert store.consume("node-a", NONCE, now=1_800_172_800) is True


@pytest.mark.parametrize("path", [":memory:", "", "   "])
def test_ephemeral_or_missing_storage_path_is_rejected(path):
    with pytest.raises(ValueError):
        SQLiteReplayStore(path)


@pytest.mark.parametrize("retention", [0, 86_400, True, 1.5])
def test_retention_must_exceed_maximum_clock_skew(retention, tmp_path):
    with pytest.raises(ValueError):
        SQLiteReplayStore(tmp_path / "replay.sqlite3", retention_seconds=retention)


@pytest.mark.parametrize("key_id,nonce", [
    ("bad key", NONCE),
    ("node-a", "tiny"),
])
def test_invalid_identifiers_are_rejected(key_id, nonce, tmp_path):
    store = SQLiteReplayStore(tmp_path / "replay.sqlite3")
    with pytest.raises(ValueError):
        store.consume(key_id, nonce, now=1_800_000_000)


def test_invalid_time_is_rejected(tmp_path):
    store = SQLiteReplayStore(tmp_path / "replay.sqlite3")
    with pytest.raises(ValueError):
        store.consume("node-a", NONCE, now=True)
