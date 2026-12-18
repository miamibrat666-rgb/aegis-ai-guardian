import json
import tempfile
import unittest
from pathlib import Path
from aegis.guardian import Decision, Guardian


class GuardianTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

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
