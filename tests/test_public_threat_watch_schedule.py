from pathlib import Path


def test_public_threat_watch_runs_every_three_hours():
    workflow = Path(".github/workflows/public-threat-watch.yml").read_text(encoding="utf-8")
    assert 'cron: "17 */3 * * *"' in workflow
    assert 'cron: "17 */6 * * *"' not in workflow


def test_public_threat_watch_remains_read_only():
    workflow = Path(".github/workflows/public-threat-watch.yml").read_text(encoding="utf-8")
    assert "contents: read" in workflow
    assert "permissions:" in workflow


def test_threat_watch_docs_disclose_actual_feed_scope():
    docs = Path("docs/PUBLIC-THREAT-WATCH.md").read_text(encoding="utf-8")
    assert "CISA" in docs
    assert "OSV" in docs
    assert "URLhaus" in docs
    assert "URLHAUS_AUTH_KEY" in docs
    assert "MITRE ATLAS" in docs
    assert "release/version watch" in docs
