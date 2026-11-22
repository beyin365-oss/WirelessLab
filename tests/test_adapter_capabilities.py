import unittest
from unittest.mock import patch

from wireless.injection.adapter_capabilities import (
    assess_driver_compatibility,
    assess_monitor_mode,
    assess_packet_injection,
    parse_monitor_mode_support,
    parse_phy_number
)


class DriverCompatibilityTests(unittest.TestCase):

    def test_known_driver_name_match(self):
        chipset = {
            "drivers": [
                "88XXau (legacy third-party driver)",
                "rtw88_8812au (mainline Linux kernel driver)"
            ]
        }

        result = assess_driver_compatibility("88XXau", chipset)

        self.assertEqual(result["status"], "DATABASE_NAME_MATCH")
        self.assertEqual(result["runtime_status"], "NOT_TESTED")

    def test_unknown_driver_is_not_verified(self):
        result = assess_driver_compatibility(
            "unknown_driver",
            {"drivers": ["88XXau"]}
        )

        self.assertEqual(result["status"], "NOT_VERIFIED")


class MonitorModeTests(unittest.TestCase):

    def test_extract_phy_number(self):
        self.assertEqual(parse_phy_number("wiphy 2"), "2")
        self.assertEqual(parse_phy_number("phy#1"), "1")
        self.assertIsNone(parse_phy_number("unknown"))

    def test_detect_monitor_mode(self):
        output = """
Wiphy phy0
Supported interface modes:
         * managed
         * AP
         * monitor
"""
        self.assertTrue(parse_monitor_mode_support(output))

    def test_monitor_word_outside_supported_section(self):
        output = """
Wiphy phy0
Some unrelated monitor information
Supported interface modes:
         * managed
         * AP
"""
        self.assertFalse(parse_monitor_mode_support(output))

    @patch(
        "wireless.injection.adapter_capabilities.run_readonly_command"
    )
    @patch(
        "wireless.injection.adapter_capabilities.check_utility"
    )
    def test_monitor_mode_driver_report(self, utility, command):
        utility.return_value = "/usr/bin/iw"
        command.side_effect = [
            {"status": "AVAILABLE", "output": "wiphy 2"},
            {
                "status": "AVAILABLE",
                "output": (
                    "Supported interface modes:\n"
                    " * managed\n"
                    " * monitor\n"
                )
            }
        ]

        result = assess_monitor_mode("wlan0")

        self.assertEqual(result["status"], "DRIVER_REPORTED")
        self.assertEqual(result["phy"], "phy2")
        self.assertEqual(result["runtime_status"], "NOT_TESTED")

    @patch(
        "wireless.injection.adapter_capabilities.check_utility"
    )
    def test_missing_iw_is_not_verified(self, utility):
        utility.return_value = "NOT_INSTALLED"

        result = assess_monitor_mode("wlan0")

        self.assertEqual(result["status"], "NOT_VERIFIED")


class PacketInjectionTests(unittest.TestCase):

    def test_database_does_not_prove_injection(self):
        chipset = {
            "packet_injection": {"status": "VERIFIED"}
        }

        result = assess_packet_injection("88XXau", chipset)

        self.assertEqual(result["status"], "NOT_VERIFIED")
        self.assertEqual(result["database_status"], "VERIFIED")
        self.assertEqual(result["runtime_status"], "NOT_TESTED")


if __name__ == "__main__":
    unittest.main()
