"""Persist public threat-watch reports in a tamper-evident Git-backed archive.

Only the bounded Markdown report is retained. Raw feed payloads, credentials,
prompts, and personal data are never archived. Git history provides durable
versioning; the SHA-256 chain detects accidental or partial edits but is not
tamper-proof against an administrator who can rewrite repository history.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "data" / "threat-watch-reports"
LEDGER = ROOT / "data" / "threat-watch-ledger.jsonl"
GENESIS = "0" * 64
MAX_REPORT_BYTES = 256 * 1024
MAX_LEDGER_BYTES = 10 * 1024 * 1024


class ArchiveError(ValueError):
    pass


def canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def verify_ledger(path: Path | None = None) -> tuple[str, int]:
    path = path or LEDGER
    if not path.exists():
        return GENESIS, 0
    if path.stat().st_size > MAX_LEDGER_BYTES:
        raise ArchiveError("ledger exceeds the configured size limit")
    previous = GENESIS
    count = 0
    with path.open("r", encoding="utf-8") as stream:
        for line in stream:
            if not line.endswith("\n"):
                raise ArchiveError("ledger contains an incomplete final record")
            try:
                item = json.loads(line)
                payload = item["payload"]
                stored_previous = item["previous_hash"]
                stored_hash = item["entry_hash"]
            except (json.JSONDecodeError, KeyError, TypeError) as exc:
                raise ArchiveError("ledger record is malformed") from exc
            if stored_previous != previous:
                raise ArchiveError("ledger chain link mismatch")
            expected = hashlib.sha256(previous.encode("ascii") + canonical(payload)).hexdigest()
            if not isinstance(stored_hash, str) or stored_hash != expected:
                raise ArchiveError("ledger entry hash mismatch")
            previous = stored_hash
            count += 1
    return previous, count


def archive_report(report_text: str, run_id: str, run_attempt: str) -> dict:
    if not isinstance(report_text, str) or not report_text.strip():
        raise ArchiveError("threat-watch report is empty")
    report_bytes = report_text.encode("utf-8")
    if len(report_bytes) > MAX_REPORT_BYTES:
        raise ArchiveError("threat-watch report exceeds the configured size limit")
    if not re.fullmatch(r"[0-9]{1,24}", run_id) or not re.fullmatch(r"[0-9]{1,8}", run_attempt):
        raise ArchiveError("workflow run identifiers are invalid")

    REPORTS.mkdir(parents=True, exist_ok=True)
    report_name = f"report-{run_id}-{run_attempt}.md"
    report_path = REPORTS / report_name
    if report_path.exists():
        existing = report_path.read_bytes()
        if existing != report_bytes:
            raise ArchiveError("refusing to overwrite an existing archived report")
        return {"archived": False, "reason": "already_archived", "report": str(report_path.relative_to(ROOT))}

    previous, count = verify_ledger()
    report_path.write_bytes(report_bytes)
    payload = {
        "sequence": count + 1,
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "source": "AEGIS public threat watch",
        "report": str(report_path.relative_to(ROOT)),
        "report_sha256": hashlib.sha256(report_bytes).hexdigest(),
        "core_values": ["Protect life", "Prevent harm", "Act responsibly"],
        "review_status": "unreviewed_evidence",
    }
    entry_hash = hashlib.sha256(previous.encode("ascii") + canonical(payload)).hexdigest()
    LEDGER.parent.mkdir(parents=True, exist_ok=True)
    with LEDGER.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps({
            "payload": payload,
            "previous_hash": previous,
            "entry_hash": entry_hash,
        }, sort_keys=True, separators=(",", ":")) + "\n")
    return {
        "archived": True,
        "sequence": count + 1,
        "report": str(report_path.relative_to(ROOT)),
        "report_sha256": payload["report_sha256"],
        "entry_hash": entry_hash,
    }


def main() -> int:
    summary = os.environ.get("GITHUB_STEP_SUMMARY", "")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    run_attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "1")
    if not summary:
        raise ArchiveError("GITHUB_STEP_SUMMARY is required")
    result = archive_report(Path(summary).read_text(encoding="utf-8"), run_id, run_attempt)
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
