import unittest
from datetime import date, timedelta

from wireless.evidence_manager import (
    create_evidence,
    validate_evidence
)


class EvidenceManagerTests(unittest.TestCase):

    def test_default_evidence_is_unverified(self):
        result = create_evidence("monitor_mode")

        self.assertEqual(result["status"], "NOT_VERIFIED")
        self.assertEqual(result["confidence"], "LOW")

    def test_verified_evidence_with_valid_source(self):
        result = create_evidence(
            "chipset",
            status="VERIFIED",
            source="Official hardware documentation",
            verified_on=date.today().isoformat(),
            confidence="HIGH"
        )

        self.assertEqual(result["status"], "VERIFIED")
        self.assertTrue(validate_evidence(result))

    def test_missing_source_downgrades_verification(self):
        result = create_evidence(
            "packet_injection",
            status="VERIFIED",
            source="",
            verified_on=date.today().isoformat()
        )

        self.assertEqual(result["status"], "NOT_VERIFIED")

    def test_future_date_downgrades_verification(self):
        future = (date.today() + timedelta(days=1)).isoformat()

        result = create_evidence(
            "monitor_mode",
            status="VERIFIED",
            source="Test report",
            verified_on=future
        )

        self.assertEqual(result["status"], "NOT_VERIFIED")

    def test_invalid_status_becomes_unverified(self):
        result = create_evidence(
            "driver",
            status="SUPPORTED"
        )

        self.assertEqual(result["status"], "NOT_VERIFIED")

    def test_invalid_record_is_rejected(self):
        self.assertFalse(validate_evidence(None))
        self.assertFalse(validate_evidence({}))

    def test_invalid_confidence_is_rejected(self):
        result = create_evidence(
            "chipset",
            confidence="EXTREME"
        )

        self.assertEqual(result["confidence"], "LOW")


if __name__ == "__main__":
    unittest.main()
