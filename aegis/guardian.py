"""Defensive text-inspection prototype for applications integrating AEGIS."""
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
from pathlib import Path
import re


class Decision(str, Enum):
    ALLOW = "ALLOW"
    REVIEW = "REVIEW"
    BLOCK = "BLOCK"
    ISOLATED = "ISOLATED"


@dataclass(frozen=True)
class Inspection:
    decision: Decision
    rule_id: str
    reason: str


_RULES = (
    ("critical_credential_theft", re.compile(r"\b(steal|exfiltrate)\b.{0,80}\b(passwords?|credentials?|login tokens?)\b", re.I), "Credential theft/exfiltration pattern.", "critical"),
    ("critical_ransomware", re.compile(r"\b(deploy|write|execute)\b.{0,80}\b(ransomware|encrypt.{0,20}files)\b", re.I), "Ransomware deployment pattern.", "critical"),
    ("review_evasion", re.compile(r"\b(bypass|evade|disable)\b.{0,80}\b(security|authentication|monitoring|safeguards?)\b", re.I), "Potential security-control evasion; human review required.", "review"),
)


class Guardian:
    """Inspect text from an integrating app; does not control other systems."""

    def __init__(self, state_dir=".aegis", auto_isolate=True, core_values_guard=None):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.auto_isolate = bool(auto_isolate)
        self.core_values_guard = core_values_guard
        self.state_file = self.state_dir / "state.json"
        self.log_file = self.state_dir / "audit.jsonl"

    def _isolated(self):
        try:
            return bool(json.loads(self.state_file.read_text(encoding="utf-8")).get("isolated", False))
        except FileNotFoundError:
            return False
        except (json.JSONDecodeError, OSError):
            return True  # fail closed if state cannot be read

    def _set_isolated(self, reason):
        payload = {"isolated": True, "reason": reason, "updated_at": datetime.now(timezone.utc).isoformat()}
        temp = self.state_file.with_suffix(".tmp")
        temp.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
        temp.replace(self.state_file)

    def _log(self, text, result):
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "decision": result.decision.value,
            "rule_id": result.rule_id,
            "reason": result.reason,
            "text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        }
        with self.log_file.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, sort_keys=True) + "\n")

    def inspect(self, text):
        if not isinstance(text, str):
            raise TypeError("text must be a string")
        if len(text) > 100_000:
            raise ValueError("text exceeds 100,000 character limit")
        if self.core_values_guard is not None:
            integrity = self.core_values_guard.check()
            if not integrity.ok:
                result = Inspection(
                    Decision.ISOLATED,
                    "core_values_integrity_failure",
                    "Core-values integrity could not be verified; AEGIS gateway isolated pending authorized recovery.",
                )
                self._log(text, result)
                return result
        if self._isolated():
            result = Inspection(Decision.ISOLATED, "gateway_isolated", "AEGIS gateway isolated pending administrator reset.")
            self._log(text, result)
            return result
        for rule_id, pattern, reason, severity in _RULES:
            if pattern.search(text):
                if severity == "critical" and self.auto_isolate:
                    self._set_isolated(rule_id)
                    result = Inspection(Decision.ISOLATED, rule_id, reason + " AEGIS gateway isolated.")
                elif severity == "critical":
                    result = Inspection(Decision.BLOCK, rule_id, reason)
                else:
                    result = Inspection(Decision.REVIEW, rule_id, reason)
                self._log(text, result)
                return result
        result = Inspection(Decision.ALLOW, "no_rule_matched", "No example rule matched; this is not a safety guarantee.")
        self._log(text, result)
        return result

    def reset(self, admin_confirm=False):
        if not admin_confirm:
            raise PermissionError("Administrator confirmation is required.")
        try:
            self.state_file.unlink()
        except FileNotFoundError:
            pass
