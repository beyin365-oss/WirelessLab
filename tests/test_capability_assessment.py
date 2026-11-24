import unittest

from unittest.mock import patch

from wireless.capability_assessment import (
    build_capability_evidence,
    collect_capability_assessment
)

from wireless.evidence_manager import create_evidence


class CapabilityEvidenceTests(unittest.TestCase):

    def test_driver_evidence_is_preserved(self):
        driver_evidence = create_evidence(
            "driver_attachment",
            source="Linux sysfs driver inspection",
            details="Test driver attachment."
        )

        result = build_capability_evidence(
            {"drivers": [{"evidence": driver_evidence}]},
            {"status": "NOT_VERIFIED", "source": "UNKNOWN", "reason": "Unavailable"},
            {"status": "NOT_VERIFIED", "reason": "Unverified"},
            {"evidence": create_evidence("kernel_compatibility")}
        )

        self.assertIs(result[0], driver_evidence)

    def test_all_evidence_domains_are_collected(self):
        kernel_evidence = create_evidence("kernel_compatibility")

        result = build_capability_evidence(
            {"drivers": []},
            {"status": "NOT_VERIFIED", "source": "UNKNOWN", "reason": "Unavailable"},
            {"status": "NOT_VERIFIED", "reason": "Unverified"},
            {"evidence": kernel_evidence}
        )

        capabilities = [item["capability"] for item in result]

        self.assertIn("monitor_mode", capabilities)
        self.assertIn("packet_injection", capabilities)
        self.assertIn("kernel_compatibility", capabilities)

    def test_injection_remains_unverified(self):
        result = build_capability_evidence(
            {"drivers": []},
            {"status": "NOT_VERIFIED", "source": "UNKNOWN", "reason": "Unavailable"},
            {"status": "NOT_VERIFIED", "reason": "No runtime verification"},
            {"evidence": create_evidence("kernel_compatibility")}
        )

        injection = next(
            item for item in result
            if item["capability"] == "packet_injection"
        )

        self.assertEqual(injection["status"], "NOT_VERIFIED")

    @patch("wireless.capability_assessment.collect_interfaces")
    @patch("wireless.capability_assessment.collect_driver_information")
    @patch("wireless.capability_assessment.assess_monitor_mode")
    @patch("wireless.capability_assessment.assess_packet_injection")
    @patch("wireless.capability_assessment.assess_kernel_compatibility")
    @patch("wireless.capability_assessment.assess_environment_preflight")
    def test_central_report_contains_kernel_assessment(
        self,
        mock_environment,
        mock_kernel,
        mock_injection,
        mock_monitor,
        mock_driver,
        mock_interfaces
    ):
        mock_environment.return_value = {
            "status": "ENVIRONMENT_RESTRICTED",
            "platform_release": "test-kernel",
            "probes": {},
            "hardware_compatibility": "NOT_VERIFIED",
        }
        mock_interfaces.return_value = {}
        mock_driver.return_value = {"drivers": []}
        mock_monitor.return_value = {
            "status": "NOT_VERIFIED",
            "source": "UNKNOWN",
            "reason": "Unavailable"
        }
        mock_injection.return_value = {
            "status": "NOT_VERIFIED",
            "reason": "Unverified"
        }
        mock_kernel.return_value = {
            "status": "NOT_VERIFIED",
            "kernel_release": "5.10.237",
            "parsed_version": (5, 10, 237),
            "evidence": create_evidence("kernel_compatibility")
        }

        report = collect_capability_assessment()

        self.assertIn("kernel_compatibility", report)
        self.assertEqual(
            report["kernel_compatibility"]["kernel_release"],
            "5.10.237"
        )
        self.assertEqual(
            report["packet_injection"]["status"],
            "NOT_VERIFIED"
        )


if __name__ == "__main__":
    unittest.main()
