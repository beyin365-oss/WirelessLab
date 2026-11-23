import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wireless.driver_detection import inspect_driver


class DriverDetectionTests(unittest.TestCase):

    def test_detect_linked_driver_and_hardware_ids(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            device = root / "wlan0" / "device"
            device.mkdir(parents=True)

            driver = root / "drivers" / "ath9k"
            driver.mkdir(parents=True)
            (device / "driver").symlink_to(driver)
            (device / "vendor").write_text("0x168c")
            (device / "device").write_text("0x0030")

            with patch("wireless.driver_detection.SYS_NET", root):
                result = inspect_driver("wlan0")

            self.assertEqual(result["status"], "AVAILABLE")
            self.assertEqual(result["driver"], "ath9k")
            self.assertTrue(result["driver_linked"])
            self.assertEqual(result["vendor_id"], "0x168c")
            self.assertEqual(result["device_id"], "0x0030")

    def test_missing_device_is_not_verified(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch("wireless.driver_detection.SYS_NET", Path(directory)):
                result = inspect_driver("wlan0")

            self.assertEqual(result["status"], "NOT_VERIFIED")
            self.assertEqual(result["driver"], "UNKNOWN")

    def test_invalid_interface_name(self):
        result = inspect_driver("")

        self.assertEqual(result["status"], "INVALID_INTERFACE")



    def test_linked_driver_has_attachment_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            device = root / "wlan0" / "device"
            device.mkdir(parents=True)

            driver = root / "drivers" / "ath9k"
            driver.mkdir(parents=True)
            (device / "driver").symlink_to(driver)

            (device / "vendor").write_text("0x168c")
            (device / "device").write_text("0x0030")

            with patch("wireless.driver_detection.SYS_NET", root):
                result = inspect_driver("wlan0")

        evidence = result["evidence"]
        self.assertEqual(evidence["capability"], "driver_attachment")
        self.assertEqual(evidence["status"], "NOT_VERIFIED")
        self.assertEqual(evidence["source"], "Linux sysfs driver inspection")

    def test_missing_device_has_unverified_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch("wireless.driver_detection.SYS_NET", Path(directory)):
                result = inspect_driver("wlan0")

        self.assertEqual(result["evidence"]["status"], "NOT_VERIFIED")

    def test_invalid_interface_has_unverified_evidence(self):
        result = inspect_driver("")

        self.assertEqual(result["evidence"]["status"], "NOT_VERIFIED")

if __name__ == "__main__":
    unittest.main()
