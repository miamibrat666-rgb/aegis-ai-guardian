import unittest
from aegis.ethical_intervention import CORE_VALUES, SYSTEM_NOTICE, create_intervention


class EthicalInterventionTests(unittest.TestCase):
    def test_creates_portable_safety_envelope(self):
        result = create_intervention(
            event_id="evt-123",
            category="suspected_credential_theft",
            severity="high",
            target_system="partner-ai",
            evidence_reference="case-456",
        )
        self.assertEqual(result["protocol"], "AEGIS-EIP")
        self.assertEqual(result["action"], "REQUEST_REFUSAL_AND_SAFE_REDIRECTION")
        self.assertIn("Do not provide instructions", result["notice"])
        self.assertGreaterEqual(len(result["core_values"]), 5)
        self.assertEqual(result["evidence_reference"], "case-456")

    def test_does_not_accept_raw_prompt_field(self):
        result = create_intervention(
            event_id="evt-123",
            category="malware",
            severity="critical",
            target_system="provider-x",
        )
        self.assertNotIn("prompt", result)
        self.assertNotIn("raw_text", result)
        self.assertNotIn("credentials", result)

    def test_rejects_invalid_severity(self):
        with self.assertRaises(ValueError):
            create_intervention(
                event_id="evt-1",
                category="unknown",
                severity="extreme",
                target_system="provider",
            )

    def test_rejects_multiline_identifiers(self):
        with self.assertRaises(ValueError):
            create_intervention(
                event_id="evt-1",
                category="bad\nvalue",
                severity="high",
                target_system="provider",
            )

    def test_core_values_are_defined(self):
        self.assertTrue(CORE_VALUES)
        self.assertIn("Do not retaliate", SYSTEM_NOTICE)


if __name__ == "__main__":
    unittest.main()
