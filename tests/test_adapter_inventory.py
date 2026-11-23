import unittest
from unittest.mock import patch

from wireless.injection.capability_verification import build_adapter_inventory


class AdapterInventoryTests(unittest.TestCase):

    def system_driver(self):
        return {
            "drivers": [{
                "interface": "wlan0",
                "status": "AVAILABLE",
                "driver": "88XXau",
                "vendor_id": "0x0bda",
                "device_id": "0x8812",
            }]
        }

    def test_known_system_adapter(self):
        with patch(
            "wireless.adapter_inventory.assess_monitor_mode",
            return_value={"status": "DRIVER_REPORTED"},
        ), patch(
            "wireless.adapter_inventory.verify_monitor_mode_runtime",
            return_value={
                "runtime_status": "NOT_VERIFIED",
                "interface": "wlan0",
            },
        ):
            inventory = build_adapter_inventory(
                self.system_driver(),
                {"results": []},
            )

        self.assertEqual(len(inventory), 1)
        adapter = inventory[0]

        self.assertEqual(adapter["hardware_id"], "0bda:8812")
        self.assertEqual(adapter["identity_status"], "IDENTIFIED")
        self.assertEqual(adapter["runtime_packet_injection"], "NOT_TESTED")
        self.assertIn("monitor_mode_assessment", adapter)

    def test_supported_monitor_mode_is_not_assumed_active(self):
        with patch(
            "wireless.adapter_inventory.assess_monitor_mode",
            return_value={"status": "DRIVER_REPORTED"},
        ), patch(
            "wireless.adapter_inventory.verify_monitor_mode_runtime",
            return_value={
                "runtime_status": "NOT_VERIFIED",
                "interface": "wlan0",
            },
        ):
            inventory = build_adapter_inventory(
                self.system_driver(),
                {"results": []},
            )

        assessment = inventory[0]["monitor_mode_assessment"]

        self.assertEqual(
            assessment["status"],
            "SUPPORTED_NOT_VERIFIED_ACTIVE",
        )
        self.assertEqual(assessment["runtime_status"], "NOT_VERIFIED")
        self.assertEqual(assessment["transition_test"], "NOT_TESTED")

    def test_active_monitor_observation_is_assessed(self):
        with patch(
            "wireless.adapter_inventory.assess_monitor_mode",
            return_value={"status": "DRIVER_REPORTED"},
        ), patch(
            "wireless.adapter_inventory.verify_monitor_mode_runtime",
            return_value={
                "runtime_status": "VERIFIED",
                        "source": "SYSTEM_INTERFACE",
                "interface": "wlan0",
                "observed_type": "monitor",
                "evidence_source": "iw dev interface info",
            },
        ):
            inventory = build_adapter_inventory(
                self.system_driver(),
                {"results": []},
            )

        assessment = inventory[0]["monitor_mode_assessment"]

        self.assertEqual(assessment["status"], "CURRENTLY_ACTIVE")
        self.assertEqual(assessment["runtime_status"], "VERIFIED")
        self.assertEqual(assessment["interface"], "wlan0")

    def test_usb_candidate_remains_unlinked(self):
        inventory = build_adapter_inventory(
            {"drivers": []},
            {
                "results": [{
                    "status": "SUCCESS",
                    "device": "/dev/bus/usb/001/002",
                    "output": "Vendor ID: 0bda\nProduct ID: 8812",
                }]
            },
        )

        self.assertEqual(len(inventory), 1)
        adapter = inventory[0]

        self.assertEqual(
            adapter["device_type"],
            "POTENTIAL_WIRELESS_ADAPTER",
        )
        self.assertFalse(adapter["interface_linked"])
        self.assertIsNone(adapter["interface"])
        self.assertNotIn("monitor_mode_assessment", adapter)
        self.assertEqual(adapter["runtime_monitor_mode"], "NOT_TESTED")
        self.assertEqual(adapter["runtime_packet_injection"], "NOT_TESTED")

    def test_empty_inputs(self):
        self.assertEqual(build_adapter_inventory({}, {}), [])


if __name__ == "__main__":
    unittest.main()
