from pathlib import Path

import pytest

from aegis.recovery_drill import run_isolated_recovery_drill


def test_synthetic_backup_restores_to_separate_clean_location(tmp_path: Path):
    result = run_isolated_recovery_drill(tmp_path)

    assert result.restored_records == 2
    assert result.source_unchanged
    assert result.corruption_rejected
    assert result.integrity_check == "ok"
    assert len(result.backup_sha256) == 64
    assert (tmp_path / "synthetic-source" / "synthetic.db").exists()
    assert (tmp_path / "isolated-recovery" / "restored.db").exists()


def test_recovery_drill_refuses_nonempty_workspace(tmp_path: Path):
    (tmp_path / "do-not-touch.txt").write_text("preserve", encoding="utf-8")

    with pytest.raises(ValueError, match="empty workspace"):
        run_isolated_recovery_drill(tmp_path)

    assert (tmp_path / "do-not-touch.txt").read_text(encoding="utf-8") == "preserve"


def test_recovery_drill_refuses_missing_workspace(tmp_path: Path):
    with pytest.raises(ValueError, match="existing empty workspace"):
        run_isolated_recovery_drill(tmp_path / "missing")
