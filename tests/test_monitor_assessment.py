import unittest

from wireless.injection.monitor_assessment import (
    assess_monitor_mode_state,
)


class MonitorAssessmentTests(unittest.TestCase):
    def setUp(self):
        self.capability = {"status": "DRIVER_REPORTED"}
        self.observation = {
            "runtime_status": "VERIFIED",
            "source": "SYSTEM_INTERFACE",
            "interface": "wlan0",
            "observed_type": "monitor",
            "evidence_source": "iw dev interface info",
        }

    def test_currently_active(self):
        result = assess_monitor_mode_state(
            "wlan0", self.capability, self.observation
        )
        self.assertEqual(result["status"], "CURRENTLY_ACTIVE")
        self.assertEqual(result["transition_test"], "NOT_TESTED")

    def test_supported_but_not_active(self):
        observation = {
            "runtime_status": "NOT_VERIFIED",
        }
        result = assess_monitor_mode_state(
            "wlan0", self.capability, observation
        )
        self.assertEqual(
            result["status"], "SUPPORTED_NOT_VERIFIED_ACTIVE"
        )

    def test_interface_mismatch_rejected(self):
        observation = dict(self.observation)
        observation["interface"] = "wlan1"

        result = assess_monitor_mode_state(
            "wlan0", self.capability, observation
        )
        self.assertNotEqual(result["status"], "CURRENTLY_ACTIVE")

    def test_missing_support(self):
        result = assess_monitor_mode_state(
            "wlan0", {}, {}
        )
        self.assertEqual(result["status"], "SUPPORT_NOT_VERIFIED")

    def test_missing_interface(self):
        result = assess_monitor_mode_state(
            "", self.capability, self.observation
        )
        self.assertEqual(result["status"], "NOT_VERIFIED")



    def test_missing_source_rejected(self):
        observation = dict(self.observation)
        observation.pop("source")

        result = assess_monitor_mode_state(
            "wlan0", self.capability, observation
        )

        self.assertNotEqual(result["status"], "CURRENTLY_ACTIVE")
        self.assertEqual(result["runtime_status"], "NOT_VERIFIED")

    def test_untrusted_source_rejected(self):
        observation = dict(self.observation)
        observation["source"] = "USB_DESCRIPTOR"

        result = assess_monitor_mode_state(
            "wlan0", self.capability, observation
        )

        self.assertNotEqual(result["status"], "CURRENTLY_ACTIVE")
        self.assertEqual(result["runtime_status"], "NOT_VERIFIED")

if __name__ == "__main__":
    unittest.main()
