import unittest
from unittest.mock import patch, MagicMock
from datetime import datetime, timedelta, timezone

from wireless.live_handshake_monitor import monitor_live_handshakes
from auditing.menu import live_passive_handshake_monitor_menu


class FakePacket:
    def __init__(self):
        self.key = object()

    def haslayer(self, layer):
        return True

    def getlayer(self, layer):
        return self.key


class LiveHandshakeMonitorTests(unittest.TestCase):

    @patch("wireless.live_handshake_monitor.get_eapol_bssid")
    @patch("wireless.live_handshake_monitor.classify_eapol_key")
    @patch("wireless.live_handshake_monitor.sniff")
    def test_counts_eapol_messages_without_storing_payloads(
        self, sniff, classify, get_bssid
    ):
        classify.side_effect = ["M1", "M2", "M3", "M4"]
        get_bssid.return_value = "02:11:22:33:44:55"

        def simulate_capture(**kwargs):
            callback = kwargs["prn"]
            for _ in range(4):
                callback(FakePacket())

        sniff.side_effect = simulate_capture

        result = monitor_live_handshakes("wlan0", 10)

        self.assertEqual(result["status"], "EAPOL_KEY_FRAMES_FOUND")
        self.assertEqual(result["total_eapol_key_frames"], 4)

        network = result["networks"][0]

        self.assertEqual(
            network["message_counts"],
            {"M1": 1, "M2": 1, "M3": 1, "M4": 1},
        )

        self.assertTrue(network["all_four_message_types_observed"])
        self.assertEqual(
            network["assessment"],
            "ALL_FOUR_TYPES_OBSERVED_NOT_CORRELATED",
        )

        self.assertFalse(result["raw_payload_stored"])
        self.assertFalse(result["sensitive_key_material_stored"])

        self.assertNotIn("password", result)
        self.assertNotIn("payload", result)

        sniff.assert_called_once()
        self.assertFalse(sniff.call_args.kwargs["store"])

    @patch("wireless.live_handshake_monitor.get_eapol_bssid")
    @patch("wireless.live_handshake_monitor.classify_eapol_key")
    @patch("wireless.live_handshake_monitor.sniff")
    def test_tracks_multiple_networks(
        self, sniff, classify, get_bssid
    ):
        classify.side_effect = ["M1", "M2"]
        get_bssid.side_effect = [
            "02:11:22:33:44:55",
            "02:11:22:33:44:66",
        ]

        sniff.side_effect = lambda **kwargs: [
            kwargs["prn"](FakePacket()),
            kwargs["prn"](FakePacket()),
        ]

        result = monitor_live_handshakes("wlan0", 10)

        self.assertEqual(len(result["networks"]), 2)
        self.assertEqual(result["total_eapol_key_frames"], 2)

    @patch("wireless.live_handshake_monitor.sniff")
    def test_invalid_interface_rejected(self, sniff):
        result = monitor_live_handshakes("../wlan0", 10)

        self.assertEqual(result["status"], "INVALID_INPUT")
        sniff.assert_not_called()

    @patch("wireless.live_handshake_monitor.sniff")
    def test_invalid_duration_rejected(self, sniff):
        for duration in (0, 301, -1, True, "30"):
            result = monitor_live_handshakes("wlan0", duration)
            self.assertEqual(result["status"], "INVALID_INPUT")

        sniff.assert_not_called()

    @patch("wireless.live_handshake_monitor.sniff")
    def test_permission_error_reported_as_environment_restricted(
        self, sniff
    ):
        sniff.side_effect = PermissionError(
            "Operation not permitted"
        )

        result = monitor_live_handshakes("wlan0", 10)

        self.assertEqual(
            result["status"],
            "ENVIRONMENT_RESTRICTED",
        )
        self.assertFalse(result["raw_payload_stored"])
        self.assertFalse(result["sensitive_key_material_stored"])

    @patch("wireless.live_handshake_monitor.sniff")
    def test_empty_observation_is_reported(self, sniff):
        result = monitor_live_handshakes("wlan0", 5)

        self.assertEqual(result["status"], "NO_EAPOL_KEY_FRAMES")
        self.assertEqual(result["total_eapol_key_frames"], 0)
        self.assertEqual(result["networks"], [])


def make_session(permitted):
    expiry = datetime.now(timezone.utc) + timedelta(days=7)

    return {
        "session_id": "test-session",
        "target": "My authorized lab",
        "scope": "My isolated test network",
        "authorization_confirmed": True,
        "authorization": {
            "type": "OWNER",
            "target": "My authorized lab",
            "scope": "My isolated test network",
            "permitted_tests": permitted,
            "confirmed": True,
            "expires_at": expiry.isoformat(),
        },
    }


class LiveHandshakeMenuTests(unittest.TestCase):

    @patch("auditing.menu.monitor_live_handshakes")
    @patch("auditing.menu.load_audit_session")
    @patch("builtins.input", side_effect=["test-session"])
    def test_missing_permission_blocks_before_monitoring(
        self, user_input, load, monitor
    ):
        load.return_value = {
            "status": "LOADED",
            "session": make_session(["OFFLINE_CAPTURE_ANALYSIS"]),
        }

        live_passive_handshake_monitor_menu()

        monitor.assert_not_called()

    @patch("auditing.menu.monitor_live_handshakes")
    @patch("auditing.menu.load_audit_session")
    @patch(
        "builtins.input",
        side_effect=["test-session", "wlan0", "10"],
    )
    def test_authorized_monitoring_saves_metadata_without_password(
        self, user_input, load, monitor
    ):
        load.return_value = {
            "status": "LOADED",
            "session": make_session([
                "LIVE_PASSIVE_HANDSHAKE_MONITORING"
            ]),
        }

        monitor.return_value = {
            "status": "EAPOL_KEY_FRAMES_FOUND",
            "interface": "wlan0",
            "duration_seconds": 10,
            "total_eapol_key_frames": 1,
            "unassociated_frames": 0,
            "unclassified_frames": 0,
            "networks": [{
                "bssid": "02:11:22:33:44:55",
                "message_counts": {
                    "M1": 1, "M2": 0, "M3": 0, "M4": 0,
                },
                "message_types_observed": ["M1"],
                "message_types_missing": ["M2", "M3", "M4"],
                "assessment": "PARTIAL_HANDSHAKE_EVIDENCE",
            }],
            "raw_payload_stored": False,
            "sensitive_key_material_stored": False,
        }

        with patch(
            "auditing.menu.record_audit_result",
            return_value={
                "status": "SAVED",
                "result_id": "test-result",
            },
        ) as record:

            live_passive_handshake_monitor_menu()

        monitor.assert_called_once_with("wlan0", 10)
        record.assert_called_once()

        args = record.call_args.args

        self.assertEqual(
            args[1],
            "LIVE_PASSIVE_HANDSHAKE_MONITORING",
        )

        findings = args[2]

        self.assertTrue(findings)
        self.assertTrue(
            all(
                item.get("raw_payload_stored") is False
                for item in findings
            )
        )

        self.assertFalse(
            any("password" in item for item in findings)
        )

        self.assertEqual(user_input.call_count, 3)


if __name__ == "__main__":
    unittest.main()
