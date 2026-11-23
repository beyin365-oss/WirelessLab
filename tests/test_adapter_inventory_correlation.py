import unittest

from wireless.adapter_inventory import build_adapter_inventory


class AdapterInventoryCorrelationTests(unittest.TestCase):
    def test_matching_ids_do_not_prove_physical_link(self):
        inventory = build_adapter_inventory(
            {
                "drivers": [{
                    "interface": "wlan0",
                    "status": "AVAILABLE",
                    "driver": "88XXau",
                    "vendor_id": "0x0bda",
                    "device_id": "0x8812"
                }]
            },
            {
                "results": [{
                    "status": "SUCCESS",
                    "device": "/dev/bus/usb/001/002",
                    "output": (
                        "Vendor ID: 0bda\n"
                        "Product ID: 8812"
                    )
                }]
            }
        )

        usb_records = [
            item for item in inventory
            if item["source"] == "USB_DESCRIPTOR"
        ]

        self.assertEqual(len(usb_records), 1)
        self.assertFalse(usb_records[0]["interface_linked"])
        self.assertIsNone(usb_records[0]["interface"])


if __name__ == "__main__":
    unittest.main()
