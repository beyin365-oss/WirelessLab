import unittest
from unittest.mock import patch

from core.compatibility import check_root


class RootDetectionTests(unittest.TestCase):

    @patch("core.compatibility.os.geteuid", return_value=0)
    def test_root_process_is_available(self, mock_geteuid):
        self.assertEqual(check_root(), "AVAILABLE")

    @patch("core.compatibility.os.geteuid", return_value=10000)
    def test_non_root_process_is_restricted(self, mock_geteuid):
        self.assertEqual(check_root(), "RESTRICTED")


if __name__ == "__main__":
    unittest.main()
