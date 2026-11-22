import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wireless import usb_detection


class USBDetectionTests(unittest.TestCase):

    def test_detect_linux_usb_device(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            device = root / "1-1"
            device.mkdir()

            (device / "idVendor").write_text("0cf3\n")
            (device / "idProduct").write_text("9271\n")
            (device / "manufacturer").write_text("Qualcomm\n")
            (device / "product").write_text("Wireless Adapter\n")

            with patch.object(usb_detection, "USB_SYSFS", root):
                result = usb_detection.detect_linux_usb()

        self.assertEqual(result["status"], "AVAILABLE")
        self.assertEqual(len(result["devices"]), 1)
        self.assertEqual(result["devices"][0]["vendor_id"], "0cf3")
        self.assertEqual(result["devices"][0]["product_id"], "9271")
        self.assertEqual(result["devices"][0]["source"], "LINUX_SYSFS")

    def test_missing_linux_usb_directory(self):
        missing = Path("/nonexistent/wirelesslab-usb")

        with patch.object(usb_detection, "USB_SYSFS", missing):
            result = usb_detection.detect_linux_usb()

        self.assertEqual(result["status"], "UNAVAILABLE")
        self.assertEqual(result["devices"], [])

    def test_android_uses_termux_detection(self):
        expected = {"status": "AVAILABLE", "devices": []}

        with patch.object(usb_detection.platform, "system", return_value="Android"):
            with patch.object(
                usb_detection,
                "detect_termux_usb",
                return_value=expected
            ) as detector:
                result = usb_detection.detect_usb_devices()

        detector.assert_called_once()
        self.assertEqual(result, expected)


if __name__ == "__main__":
    unittest.main()
