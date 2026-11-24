import unittest
from unittest.mock import patch

from wireless.capability_assessment import assess_environment_preflight


class EnvironmentPreflightTests(unittest.TestCase):

    @patch("wireless.capability_assessment.check_utility")
    @patch("wireless.capability_assessment.run_readonly_command")
    def test_permission_restrictions_are_not_hardware_failure(
        self, mock_run, mock_utility
    ):
        mock_utility.return_value = "/usr/bin/iw"
        mock_run.return_value = {
            "status": "RESTRICTED",
            "output": "",
            "stderr": "Permission denied",
            "failure_class": "OS_PERMISSION_RESTRICTED",
        }

        result = assess_environment_preflight()

        self.assertEqual(result["status"], "ENVIRONMENT_RESTRICTED")
        self.assertEqual(result["hardware_compatibility"], "NOT_VERIFIED")
        self.assertEqual(result["packet_injection"], "NOT_TESTED")

    @patch("wireless.capability_assessment.check_utility")
    def test_missing_utilities_are_unavailable(self, mock_utility):
        mock_utility.return_value = "NOT_INSTALLED"

        result = assess_environment_preflight()

        self.assertEqual(result["status"], "UNAVAILABLE")
        for probe in result["probes"].values():
            self.assertEqual(probe["assessment"], "UNAVAILABLE")

    @patch("wireless.capability_assessment.check_utility")
    @patch("wireless.capability_assessment.run_readonly_command")
    def test_successful_readonly_probes_are_available(
        self, mock_run, mock_utility
    ):
        mock_utility.return_value = "/usr/bin/iw"
        mock_run.return_value = {
            "status": "AVAILABLE",
            "output": "diagnostic completed",
            "stderr": "",
            "failure_class": None,
        }

        result = assess_environment_preflight()

        self.assertEqual(result["status"], "AVAILABLE")
        self.assertEqual(result["hardware_compatibility"], "NOT_VERIFIED")
        self.assertEqual(result["monitor_mode_transition"], "NOT_TESTED")
        self.assertEqual(result["packet_injection"], "NOT_TESTED")


if __name__ == "__main__":
    unittest.main()
