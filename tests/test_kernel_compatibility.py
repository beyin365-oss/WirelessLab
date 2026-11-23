import unittest
from unittest.mock import patch

from wireless.kernel_compatibility import (
    get_kernel_release,
    parse_kernel_version,
    assess_kernel_compatibility
)


class KernelVersionTests(unittest.TestCase):

    def test_parse_standard_kernel_version(self):
        self.assertEqual(
            parse_kernel_version("6.14.2-generic"),
            (6, 14, 2)
        )

    def test_parse_android_kernel_version(self):
        self.assertEqual(
            parse_kernel_version(
                "5.10.237-android12-9-00014"
            ),
            (5, 10, 237)
        )

    def test_invalid_kernel_version(self):
        self.assertIsNone(parse_kernel_version("unknown"))

    def test_invalid_input(self):
        self.assertIsNone(parse_kernel_version(None))

    @patch("wireless.kernel_compatibility.subprocess.run")
    def test_kernel_release_detection(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stdout = "5.10.237-android12\n"

        self.assertEqual(
            get_kernel_release(),
            "5.10.237-android12"
        )

    @patch("wireless.kernel_compatibility.subprocess.run")
    def test_kernel_detection_failure(self, mock_run):
        mock_run.side_effect = OSError

        self.assertEqual(get_kernel_release(), "UNKNOWN")

    @patch("wireless.kernel_compatibility.get_kernel_release")
    @patch("wireless.kernel_compatibility.platform.system")
    @patch("wireless.kernel_compatibility.platform.release")
    def test_android_kernel_remains_unverified(
        self, mock_release, mock_system, mock_kernel
    ):
        mock_system.return_value = "Android"
        mock_release.return_value = "14"
        mock_kernel.return_value = "5.10.237-android12"

        report = assess_kernel_compatibility()

        self.assertEqual(report["platform"], "Android")
        self.assertEqual(report["android_version"], "14")
        self.assertEqual(report["parsed_version"], (5, 10, 237))
        self.assertEqual(report["status"], "NOT_VERIFIED")
        self.assertEqual(report["evidence"]["status"], "NOT_VERIFIED")


if __name__ == "__main__":
    unittest.main()
