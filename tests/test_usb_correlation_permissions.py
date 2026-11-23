import unittest
from unittest.mock import patch

import wireless.usb_interface_correlation as correlation


class PermissionDeniedPath:
    def __truediv__(self, other):
        return self

    def exists(self):
        raise PermissionError("Permission denied")


class USBPermissionTests(unittest.TestCase):
    @patch.object(
        correlation,
        "SYS_NET",
        PermissionDeniedPath()
    )
    def test_permission_denied_returns_not_verified(self):
        result = correlation.correlate_wireless_interface("wlan0")

        self.assertEqual(result["status"], "NOT_VERIFIED")
        self.assertEqual(result["interface"], "wlan0")


if __name__ == "__main__":
    unittest.main()
