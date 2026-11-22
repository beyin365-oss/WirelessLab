import unittest
from unittest.mock import patch

from wireless import usb_identification


class USBIdentificationTests(unittest.TestCase):

    def test_linux_devices_skip_termux_bridge(self):
        report = {
            "status": "AVAILABLE",
            "devices": [{
                "device": "1-1",
                "vendor_id": "0cf3",
                "product_id": "9271",
                "manufacturer": "Qualcomm",
                "product": "Wireless Adapter",
                "source": "LINUX_SYSFS"
            }]
        }

        with patch.object(
            usb_identification,
            "inspect_connected_usb_devices"
        ) as bridge:
            results = usb_identification.identify_detected_devices(report)

        bridge.assert_not_called()
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["source"], "LINUX_SYSFS")
        self.assertEqual(results[0]["usb_device"], "1-1")

    def test_termux_devices_use_descriptor_bridge(self):
        report = {
            "status": "AVAILABLE",
            "devices": [{"device": "/dev/bus/usb/001/002"}]
        }

        descriptor_result = {
            "status": "COMPLETED",
            "results": [{
                "status": "SUCCESS",
                "device": "usb-device",
                "output": (
                    "Vendor ID: 0x0cf3\n"
                    "Product ID: 0x9271\n"
                    "Manufacturer: Qualcomm\n"
                    "Product: Wireless Adapter"
                )
            }]
        }

        with patch.object(
            usb_identification,
            "inspect_connected_usb_devices",
            return_value=descriptor_result
        ) as bridge:
            results = usb_identification.identify_detected_devices(report)

        bridge.assert_called_once()
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["source"], "TERMUX_DESCRIPTOR")

    def test_invalid_report_is_rejected(self):
        self.assertEqual(
            usb_identification.identify_detected_devices(None),
            []
        )

    def test_unknown_device_is_not_verified_as_wireless(self):
        with patch.object(
            usb_identification,
            "identify_chipset",
            return_value={"status": "UNKNOWN"}
        ):
            result = usb_identification.identify_usb_device({
                "vendor_id": "ffff",
                "product_id": "ffff"
            })

        self.assertEqual(result["device_type"], "UNKNOWN_DEVICE")
        self.assertEqual(result["wireless_adapter"], "NOT VERIFIED")
        self.assertEqual(
            result["packet_injection"]["status"],
            "NOT_VERIFIED"
        )


if __name__ == "__main__":
    unittest.main()
