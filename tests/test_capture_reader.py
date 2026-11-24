import tempfile
import unittest
from pathlib import Path

from scapy.utils import wrpcap
from scapy.layers.dot11 import RadioTap, Dot11

from auditing.capture_reader import inspect_capture


class CaptureReaderTests(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_missing_file(self):
        result = inspect_capture(self.directory / "missing.pcap")
        self.assertEqual(result["status"], "FILE_NOT_FOUND")

    def test_unsupported_format(self):
        path = self.directory / "capture.txt"
        path.write_text("not a capture")
        result = inspect_capture(path)
        self.assertEqual(result["status"], "UNSUPPORTED_FORMAT")

    def test_empty_valid_capture(self):
        path = self.directory / "empty.pcap"
        wrpcap(str(path), [])

        result = inspect_capture(path)

        self.assertEqual(result["status"], "ANALYZED")
        self.assertEqual(result["packet_count"], 0)
        self.assertEqual(result["wireless_frame_count"], 0)

    def test_malformed_capture(self):
        path = self.directory / "broken.pcap"
        path.write_bytes(b"this is not a valid capture")

        result = inspect_capture(path)

        self.assertEqual(result["status"], "READ_ERROR")
        self.assertIn("reason", result)

    def test_packet_and_wireless_frame_counts(self):
        path = self.directory / "mixed.pcap"

        packets = [
            RadioTap() / Dot11(
                type=0,
                subtype=8,
                addr1="ff:ff:ff:ff:ff:ff",
                addr2="02:11:22:33:44:55",
                addr3="02:11:22:33:44:55",
            ),
            RadioTap() / Dot11(
                type=0,
                subtype=8,
                addr1="ff:ff:ff:ff:ff:ff",
                addr2="02:11:22:33:44:66",
                addr3="02:11:22:33:44:66",
            ),
        ]
        wrpcap(str(path), packets)

        result = inspect_capture(path)

        self.assertEqual(result["status"], "ANALYZED")
        self.assertEqual(result["packet_count"], 2)
        self.assertEqual(result["wireless_frame_count"], 2)
        self.assertEqual(result["format"], ".pcap")


if __name__ == "__main__":
    unittest.main()
