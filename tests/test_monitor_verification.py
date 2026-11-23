import unittest

from wireless.injection.monitor_verification import (
    verify_monitor_mode_runtime,
)


class MonitorRuntimeVerificationTests(unittest.TestCase):

    def test_current_monitor_mode_is_verified(self):
        result = verify_monitor_mode_runtime(
            "wlan0",
            lambda command: {
                "status": "AVAILABLE",
                "output": "Interface wlan0\n\ttype monitor\n",
            },
        )
        self.assertEqual(result["runtime_status"], "VERIFIED")

    def test_managed_mode_is_not_verified(self):
        result = verify_monitor_mode_runtime(
            "wlan0",
            lambda command: {
                "status": "AVAILABLE",
                "output": "Interface wlan0\n\ttype managed\n",
            },
        )
        self.assertEqual(result["status"], "NOT_TESTED")

    def test_permission_restriction_is_blocked(self):
        result = verify_monitor_mode_runtime(
            "wlan0",
            lambda command: {
                "status": "RESTRICTED",
                "output": "",
            },
        )
        self.assertEqual(result["status"], "BLOCKED")

    def test_missing_interface_is_not_tested(self):
        result = verify_monitor_mode_runtime(
            "",
            lambda command: None,
        )
        self.assertEqual(result["status"], "NOT_TESTED")

    def test_missing_type_is_not_verified(self):
        result = verify_monitor_mode_runtime(
            "wlan0",
            lambda command: {
                "status": "AVAILABLE",
                "output": "Interface wlan0\n",
            },
        )
        self.assertEqual(result["runtime_status"], "NOT_VERIFIED")


if __name__ == "__main__":
    unittest.main()
