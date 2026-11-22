import unittest

from wireless.injection.capability_verification import build_adapter_inventory


class AdapterInventoryTests(unittest.TestCase):
    def test_known_system_adapter(self):
        inventory = build_adapter_inventory(
            {"drivers": [{
                "interface": "wlan0",
                "status": "AVAILABLE",
                "driver": "88XXau",
                "vendor_id": "0x0bda",
                "device_id": "0x8812"
            }]},
            {"results": []}
        )

        self.assertEqual(len(inventory), 1)
        self.assertEqual(inventory[0]["hardware_id"], "0bda:8812")
        self.assertEqual(inventory[0]["identity_status"], "IDENTIFIED")
        self.assertEqual(inventory[0]["runtime_packet_injection"], "NOT_TESTED")

    def test_usb_candidate_remains_unlinked(self):
        inventory = build_adapter_inventory(
            {"drivers": []},
            {"results": [{
                "status": "SUCCESS",
                "device": "/dev/bus/usb/001/002",
                "output": "Vendor ID: 0bda\nProduct ID: 8812"
            }]}
        )

        self.assertEqual(len(inventory), 1)
        self.assertEqual(inventory[0]["device_type"], "POTENTIAL_WIRELESS_ADAPTER")
        self.assertFalse(inventory[0]["interface_linked"])
        self.assertIsNone(inventory[0]["interface"])

    def test_empty_inputs(self):
        self.assertEqual(build_adapter_inventory({}, {}), [])


if __name__ == "__main__":
    unittest.main()
