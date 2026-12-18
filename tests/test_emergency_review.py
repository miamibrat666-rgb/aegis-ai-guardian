import unittest

from aegis.emergency_review import (
    ReviewStatus, ThreatSignal, Urgency, build_referral_packet,
    open_case, record_review,
)


class EmergencyReviewTests(unittest.TestCase):
    def signal(self):
        return ThreatSignal(
            category="credible_violence_concern",
            urgency=Urgency.URGENT,
            source_system="authorized-provider-gateway",
            evidence_reference="vault://case-evidence/abc123",
            summary="Reviewer-facing factual summary; raw conversation is not stored here.",
            model_confidence=0.82,
        )

    def test_new_case_requires_human_review(self):
        case = open_case(self.signal())
        self.assertEqual(case.status, ReviewStatus.PENDING)
        with self.assertRaises(PermissionError):
            build_referral_packet(case)

    def test_escalation_requires_legal_basis(self):
        case = open_case(self.signal())
        with self.assertRaises(ValueError):
            record_review(
                case, reviewer_id="reviewer-7",
                status=ReviewStatus.ESCALATION_APPROVED,
                notes="Evidence reviewed", approved_recipient="local-authority",
            )

    def test_escalation_requires_authorized_recipient(self):
        case = open_case(self.signal())
        with self.assertRaises(ValueError):
            record_review(
                case, reviewer_id="reviewer-7",
                status=ReviewStatus.ESCALATION_APPROVED,
                notes="Evidence reviewed", legal_basis_recorded=True,
            )

    def test_approved_packet_is_minimal_and_not_sent(self):
        case = open_case(self.signal())
        record_review(
            case, reviewer_id="reviewer-7",
            status=ReviewStatus.ESCALATION_APPROVED,
            notes="Human reviewer verified the source material and documented the basis.",
            legal_basis_recorded=True,
            approved_recipient="authorized-law-enforcement-contact",
        )
        packet = build_referral_packet(case)
        self.assertEqual(packet["recipient"], "authorized-law-enforcement-contact")
        self.assertIn("not a finding of guilt", packet["notice"])
        self.assertNotIn("raw_conversation", packet)

    def test_non_escalation_decision_cannot_create_packet(self):
        case = open_case(self.signal())
        record_review(
            case, reviewer_id="reviewer-7",
            status=ReviewStatus.NO_ACTION, notes="Insufficient evidence",
        )
        with self.assertRaises(PermissionError):
            build_referral_packet(case)

    def test_invalid_confidence_is_rejected(self):
        signal = self.signal()
        invalid = ThreatSignal(
            signal.category, signal.urgency, signal.source_system,
            signal.evidence_reference, signal.summary, 1.5,
        )
        with self.assertRaises(ValueError):
            open_case(invalid)


if __name__ == "__main__":
    unittest.main()
