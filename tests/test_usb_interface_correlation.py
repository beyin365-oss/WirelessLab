import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wireless import usb_interface_correlation as correlation


class USBInterfaceCorrelationTests(unittest.TestCase):

    def test_usb_parent_is_detected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)

            usb = root / "devices" / "1-1"
            interface_device = usb / "1-1:1.0"
            interface_device.mkdir(parents=True)

            (usb / "idVendor").write_text("0cf3\n")
            (usb / "idProduct").write_text("9271\n")

            net = root / "net" / "wlan0"
            net.mkdir(parents=True)
            (net / "device").symlink_to(interface_device)

            with patch.object(correlation, "SYS_NET", root / "net"):
                result = correlation.correlate_wireless_interface("wlan0")

        self.assertEqual(result["status"], "MATCHED")
        self.assertEqual(result["usb_device"], "1-1")
        self.assertEqual(result["vendor_id"], "0cf3")
        self.assertEqual(result["product_id"], "9271")

    def test_missing_device_is_not_verified(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch.object(correlation, "SYS_NET", Path(temp)):
                result = correlation.correlate_wireless_interface("wlan0")

        self.assertEqual(result["status"], "NOT_VERIFIED")

    def test_invalid_interface_name(self):
        result = correlation.correlate_wireless_interface("")

        self.assertEqual(result["status"], "INVALID_INTERFACE")

    def test_multiple_interfaces_are_processed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            net = root / "net"
            net.mkdir()

            with patch.object(correlation, "SYS_NET", net):
                results = correlation.correlate_all_wireless_interfaces(
                    ["wlan0", "wlan1"]
                )

        self.assertEqual(len(results), 2)
        self.assertEqual(
            [item["status"] for item in results],
            ["NOT_VERIFIED", "NOT_VERIFIED"]
        )


if __name__ == "__main__":
    unittest.main()
