"""Self-check and narrowly scoped self-repair for the AEGIS runtime."""
from datetime import datetime, timezone
import os
from pathlib import Path
import platform
import tempfile


def run_self_check(state_dir: str, api_key_configured: bool) -> dict:
    """Return operational checks without exposing secrets or user content."""
    path = Path(state_dir)
    checks = []
    try:
        path.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(prefix=".aegis-check-", dir=path, delete=True):
            pass
        storage = "pass"
    except OSError:
        storage = "fail"
    checks.append({"name": "state_storage_writable", "status": storage})
    checks.append({"name": "api_key_configured", "status": "pass" if api_key_configured else "fail"})
    checks.append({"name": "python_runtime", "status": "pass" if platform.python_version_tuple()[0] == "3" else "fail"})
    return {
        "service": "aegis-ai-guardian",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "overall": "healthy" if all(c["status"] == "pass" for c in checks) else "attention_required",
        "checks": checks,
        "repairable": ["state_storage_writable"],
        "non_auto_repairable": ["api_key_configured", "python_runtime"],
    }


def repair_state_storage(state_dir: str) -> dict:
    """Recreate/check only the local state directory; never change policy or secrets."""
    path = Path(state_dir)
    path.mkdir(parents=True, exist_ok=True)
    try:
        with tempfile.NamedTemporaryFile(prefix=".aegis-repair-", dir=path, delete=True):
            pass
    except OSError as exc:
        raise RuntimeError("State storage is still not writable.") from exc
    return {
        "action": "ensure_state_storage",
        "status": "repaired",
        "path": str(path),
        "completed_at": datetime.now(timezone.utc).isoformat(),
    }
