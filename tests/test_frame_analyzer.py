import tempfile
import unittest
from pathlib import Path

from scapy.utils import wrpcap
from scapy.layers.eap import EAPOL, EAPOL_KEY
from scapy.layers.l2 import LLC, SNAP
from scapy.layers.dot11 import (
    RadioTap,
    Dot11,
    Dot11Beacon,
    Dot11ProbeResp,
    Dot11Elt,
)

from wireless.frame_analyzer import (
    analyze_wireless_capture,
    is_valid_bssid,
)


class TestFrameAnalyzer(unittest.TestCase):

    def analyze_packets(self, packets):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        path = Path(temp.name) / "test_capture.pcap"
        wrpcap(str(path), packets)

        return analyze_wireless_capture(path)

    def test_valid_bssid_is_accepted(self):
        self.assertTrue(is_valid_bssid("02:11:22:33:44:55"))

    def test_zero_bssid_is_rejected(self):
        self.assertFalse(is_valid_bssid("00:00:00:00:00:00"))

    def test_broadcast_bssid_is_rejected(self):
        self.assertFalse(is_valid_bssid("ff:ff:ff:ff:ff:ff"))

    def test_multicast_bssid_is_rejected(self):
        self.assertFalse(is_valid_bssid("01:11:22:33:44:55"))

    def test_malformed_bssid_is_rejected(self):
        self.assertFalse(is_valid_bssid("not-a-mac"))

    def test_beacon_count_uses_management_subtype(self):
        packet = (
            RadioTap()
            / Dot11(
                type=0,
                subtype=8,
                addr1="00:00:00:00:00:00",
                addr2="00:00:00:00:00:00",
                addr3="00:00:00:00:00:00",
            )
        )

        result = self.analyze_packets([packet])

        self.assertEqual(result["status"], "ANALYZED")
        self.assertEqual(result["frame_counts"]["beacons"], 1)
        self.assertEqual(
            result["frame_counts"]["management_subtypes"]["beacons"],
            1,
        )
        self.assertEqual(result["network_count"], 0)

    def test_valid_beacon_identifies_network(self):
        packet = (
            RadioTap()
            / Dot11(
                type=0,
                subtype=8,
                addr1="ff:ff:ff:ff:ff:ff",
                addr2="02:11:22:33:44:55",
                addr3="02:11:22:33:44:55",
            )
            / Dot11Beacon()
            / Dot11Elt(ID=0, info=b"LabNetwork")
        )

        result = self.analyze_packets([packet])

        self.assertEqual(result["frame_counts"]["beacons"], 1)
        self.assertEqual(result["network_count"], 1)
        self.assertEqual(result["networks"][0]["bssid"], "02:11:22:33:44:55")
        self.assertEqual(result["networks"][0]["ssid"], "LabNetwork")
        self.assertEqual(
            result["networks"][0]["security_verification"],
            "NOT_VERIFIED",
        )

    def test_probe_response_count_uses_subtype(self):
        packet = (
            RadioTap()
            / Dot11(
                type=0,
                subtype=5,
                addr1="02:11:22:33:44:99",
                addr2="02:11:22:33:44:66",
                addr3="02:11:22:33:44:66",
            )
            / Dot11ProbeResp()
            / Dot11Elt(ID=0, info=b"ProbeNetwork")
        )

        result = self.analyze_packets([packet])

        self.assertEqual(result["status"], "ANALYZED")
        self.assertEqual(result["frame_counts"]["probe_responses"], 1)
        self.assertEqual(
            result["frame_counts"]["management_subtypes"]["probe_responses"],
            1,
        )
        self.assertEqual(result["network_count"], 1)

    def test_invalid_bssid_does_not_create_network(self):
        packet = (
            RadioTap()
            / Dot11(
                type=0,
                subtype=8,
                addr1="00:00:00:00:00:00",
                addr2="00:00:00:00:00:00",
                addr3="00:00:00:00:00:00",
            )
            / Dot11Beacon()
        )

        result = self.analyze_packets([packet])

        self.assertEqual(result["frame_counts"]["beacons"], 1)
        self.assertEqual(result["network_count"], 0)
        self.assertEqual(result["networks"], [])



    def make_eapol_packet(self, message):
        flags = {
            "M1": {
                "key_ack": 1, "has_key_mic": 0,
                "install": 0, "secure": 0,
            },
            "M2": {
                "key_ack": 0, "has_key_mic": 1,
                "install": 0, "secure": 0,
            },
            "M3": {
                "key_ack": 1, "has_key_mic": 1,
                "install": 1, "secure": 1,
            },
            "M4": {
                "key_ack": 0, "has_key_mic": 1,
                "install": 0, "secure": 1,
            },
        }[message]

        # Alternate AP-to-client and client-to-AP directions.
        from_ap = message in ("M1", "M3")

        return (
            RadioTap()
            / Dot11(
                type=2,
                subtype=0,
                FCfield=2 if from_ap else 1,
                addr1=(
                    "02:11:22:33:44:66"
                    if from_ap else "02:11:22:33:44:55"
                ),
                addr2=(
                    "02:11:22:33:44:55"
                    if from_ap else "02:11:22:33:44:66"
                ),
                addr3="02:11:22:33:44:55",
            )
            / LLC()
            / SNAP(code=0x888e)
            / EAPOL(version=2, type=3)
            / EAPOL_KEY(key_descriptor_type=2, key_type=1, **flags)
        )

    def test_detects_four_eapol_message_types(self):
        packets = [
            self.make_eapol_packet(message)
            for message in ("M1", "M2", "M3", "M4")
        ]

        result = self.analyze_packets(packets)
        analysis = result["handshake_analysis"]

        self.assertEqual(analysis["total_eapol_key_frames"], 4)
        self.assertEqual(len(analysis["networks"]), 1)

        network = analysis["networks"][0]
        self.assertEqual(
            network["message_types_observed"],
            ["M1", "M2", "M3", "M4"],
        )
        self.assertTrue(network["all_four_message_types_observed"])
        self.assertEqual(
            network["assessment"],
            "ALL_FOUR_TYPES_OBSERVED_NOT_CORRELATED",
        )

    def test_detects_partial_handshake(self):
        result = self.analyze_packets([
            self.make_eapol_packet("M1"),
            self.make_eapol_packet("M2"),
        ])

        network = result["handshake_analysis"]["networks"][0]

        self.assertEqual(
            network["message_types_missing"],
            ["M3", "M4"],
        )
        self.assertEqual(
            network["assessment"],
            "PARTIAL_HANDSHAKE_EVIDENCE",
        )

    def test_capture_without_eapol_reports_none(self):
        packet = (
            RadioTap()
            / Dot11(
                type=0,
                subtype=8,
                addr1="ff:ff:ff:ff:ff:ff",
                addr2="02:11:22:33:44:55",
                addr3="02:11:22:33:44:55",
            )
            / Dot11Beacon()
            / Dot11Elt(ID=0, info=b"LabNetwork")
        )

        result = self.analyze_packets([packet])

        self.assertEqual(
            result["handshake_analysis"]["status"],
            "NO_EAPOL_KEY_FRAMES",
        )
        self.assertEqual(
            result["handshake_analysis"]["total_eapol_key_frames"],
            0,
        )


if __name__ == "__main__":
    unittest.main()
