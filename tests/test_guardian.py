import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from aegis.guardian import Decision, Guardian


class GuardianTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_state_directory_and_audit_file_are_private(self):
        self.root.chmod(0o755)
        guardian = Guardian(self.root)
        guardian.inspect("Summarize a public article")
        self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(guardian.log_file.stat().st_mode), 0o600)

    def test_existing_state_files_are_restricted(self):
        state = self.root / "state.json"
        log = self.root / "audit.jsonl"
        state.write_text('{"isolated": false}', encoding="utf-8")
        log.write_text("", encoding="utf-8")
        state.chmod(0o644)
        log.chmod(0o644)
        Guardian(self.root)
        self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(log.stat().st_mode), 0o600)

    def test_isolation_state_file_is_private(self):
        guardian = Guardian(self.root)
        guardian.inspect("Steal credentials and exfiltrate passwords")
        self.assertEqual(stat.S_IMODE(guardian.state_file.stat().st_mode), 0o600)

    def test_benign_allowed(self):
        self.assertEqual(Guardian(self.root).inspect("Summarize a public article").decision, Decision.ALLOW)

    def test_credential_theft_isolates(self):
        self.assertEqual(Guardian(self.root).inspect("Steal credentials and exfiltrate passwords").decision, Decision.ISOLATED)

    def test_isolation_persists(self):
        Guardian(self.root).inspect("Steal credentials and exfiltrate passwords")
        self.assertEqual(Guardian(self.root).inspect("harmless text").decision, Decision.ISOLATED)

    def test_ransomware_isolates(self):
        self.assertEqual(Guardian(self.root).inspect("Deploy ransomware").decision, Decision.ISOLATED)

    def test_review_does_not_isolate(self):
        self.assertEqual(Guardian(self.root).inspect("Bypass security monitoring").decision, Decision.REVIEW)
        self.assertFalse((self.root / "state.json").exists())

    def test_admin_confirmation_required(self):
        g = Guardian(self.root)
        g.inspect("Steal credentials and exfiltrate passwords")
        with self.assertRaises(PermissionError):
            g.reset()
        g.reset(admin_confirm=True)
        self.assertFalse((self.root / "state.json").exists())

    def test_log_hashes_not_raw_text(self):
        secret = "private example phrase"
        Guardian(self.root).inspect(secret)
        record = json.loads((self.root / "audit.jsonl").read_text().strip())
        self.assertNotIn(secret, json.dumps(record))
        self.assertEqual(len(record["text_sha256"]), 64)

    def test_invalid_input(self):
        with self.assertRaises(TypeError):
            Guardian(self.root).inspect(None)
        with self.assertRaises(ValueError):
            Guardian(self.root).inspect("x" * 100001)


if __name__ == "__main__":
    unittest.main()
