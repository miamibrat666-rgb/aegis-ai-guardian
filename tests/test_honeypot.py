import json
import tempfile
import unittest
from pathlib import Path
from aegis.honeypot import Honeypot, DECOY_ROUTES


class HoneypotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "events.jsonl"
        self.honeypot = Honeypot(self.path)

    def test_records_decoy_hit_metadata_only(self):
        self.assertTrue(self.honeypot.record("192.0.2.10", "GET", "/admin?token=secret", "TestBot"))
        event = json.loads(self.path.read_text().strip())
        self.assertEqual(event["source_ip"], "192.0.2.10")
        self.assertEqual(event["route"], "/admin")
        self.assertEqual(event["user_agent"], "TestBot")
        self.assertNotIn("secret", json.dumps(event))
        self.assertNotIn("password", json.dumps(event))

    def test_ignores_non_decoy_route(self):
        self.assertFalse(self.honeypot.record("192.0.2.10", "GET", "/public"))
        self.assertFalse(self.path.exists())

    def test_rejects_invalid_ip_without_crashing(self):
        self.assertTrue(self.honeypot.record("not-an-ip", "GET", "/login"))
        event = json.loads(self.path.read_text().strip())
        self.assertEqual(event["source_ip"], "invalid")

    def test_route_allowlist_is_fixed(self):
        self.assertIn("/.env", DECOY_ROUTES)


if __name__ == "__main__":
    unittest.main()
