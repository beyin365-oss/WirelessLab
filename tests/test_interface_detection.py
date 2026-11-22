import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wireless.interface_detection import (
    detect_sys_interfaces,
    detect_wireless_interfaces,
)


class InterfaceDetectionTests(unittest.TestCase):

    def test_detect_system_interfaces(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "lo").mkdir()
            (root / "wlan0").mkdir()

            with patch("wireless.interface_detection.INTERFACE_DIRECTORY", root):
                result = detect_sys_interfaces()

            self.assertEqual(result["status"], "AVAILABLE")
            self.assertEqual(result["interfaces"], ["lo", "wlan0"])

    def test_detect_wireless_interface(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "wlan0" / "wireless").mkdir(parents=True)
            (root / "lo").mkdir()

            with patch("wireless.interface_detection.INTERFACE_DIRECTORY", root):
                result = detect_wireless_interfaces()

            self.assertEqual(result["status"], "AVAILABLE")
            self.assertEqual(result["interfaces"], ["wlan0"])

    def test_missing_interface_directory(self):
        missing = Path("/nonexistent/wirelesslab-test-directory")

        with patch("wireless.interface_detection.INTERFACE_DIRECTORY", missing):
            result = detect_sys_interfaces()

        self.assertEqual(result["status"], "UNAVAILABLE")
        self.assertEqual(result["interfaces"], [])


if __name__ == "__main__":
    unittest.main()
