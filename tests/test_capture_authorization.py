import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from auditing.authorization import validate_authorization
from auditing.audit_engine import record_audit_result
from auditing.menu import analyze_capture_menu


def make_session(permitted=None, expired=False):
    expiry = datetime.now(timezone.utc) + timedelta(days=7)
    if expired:
        expiry = datetime.now(timezone.utc) - timedelta(days=1)

    return {
        "session_id": "test-session",
        "target": "My authorized lab",
        "scope": "My isolated test network",
        "authorization_confirmed": True,
        "authorization": {
            "type": "OWNER",
            "target": "My authorized lab",
            "scope": "My isolated test network",
            "permitted_tests": permitted or ["OFFLINE_CAPTURE_ANALYSIS"],
            "confirmed": True,
            "expires_at": expiry.isoformat(),
        },
    }


class CaptureAuthorizationTests(unittest.TestCase):

    @patch("auditing.menu.inspect_capture")
    @patch("auditing.menu.load_audit_session")
    @patch("builtins.input", side_effect=["test-session"])
    def test_missing_permission_blocks_before_capture_read(
        self, user_input, load, inspect
    ):
        load.return_value = {
            "status": "LOADED",
            "session": make_session(["PASSIVE_DIAGNOSTICS"]),
        }

        analyze_capture_menu()

        inspect.assert_not_called()

    @patch("auditing.menu.inspect_capture")
    @patch("auditing.menu.load_audit_session")
    @patch("builtins.input", side_effect=["test-session"])
    def test_expired_authorization_blocks_before_capture_read(
        self, user_input, load, inspect
    ):
        load.return_value = {
            "status": "LOADED",
            "session": make_session(expired=True),
        }

        analyze_capture_menu()

        inspect.assert_not_called()

    @patch("auditing.menu.record_audit_result")
    @patch("auditing.menu.analyze_wireless_capture")
    @patch("auditing.menu.inspect_capture")
    @patch("auditing.menu.load_audit_session")
    @patch("builtins.input", side_effect=["test-session", "sample.pcap"])
    def test_valid_authorization_allows_capture_analysis(
        self, user_input, load, inspect, analyze, record
    ):
        load.return_value = {
            "status": "LOADED",
            "session": make_session(),
        }
        inspect.return_value = {
            "status": "ANALYZED",
            "filename": "sample.pcap",
            "packet_count": 1,
            "wireless_frame_count": 1,
        }
        analyze.return_value = {
            "status": "ANALYZED",
            "network_count": 0,
            "networks": [],
        }
        record.return_value = {
            "status": "SAVED",
            "result_id": "test-result",
        }

        analyze_capture_menu()

        inspect.assert_called_once_with("sample.pcap")
        analyze.assert_called_once_with("sample.pcap")
        record.assert_called_once()

    @patch("auditing.audit_engine.load_audit_session")
    def test_result_recorder_rejects_missing_capture_permission(self, load):
        load.return_value = {
            "status": "LOADED",
            "session": make_session(["PASSIVE_DIAGNOSTICS"]),
        }

        result = record_audit_result(
            "test-session",
            "OFFLINE_CAPTURE_ANALYSIS",
            [],
        )

        self.assertEqual(result["status"], "AUTHORIZATION_REQUIRED")

    @patch("auditing.audit_engine.load_audit_session")
    def test_result_recorder_rejects_expired_authorization(self, load):
        load.return_value = {
            "status": "LOADED",
            "session": make_session(expired=True),
        }

        result = record_audit_result(
            "test-session",
            "OFFLINE_CAPTURE_ANALYSIS",
            [],
        )

        self.assertEqual(result["status"], "AUTHORIZATION_REQUIRED")
        self.assertEqual(result["authorization_status"], "EXPIRED")


    @patch("auditing.menu.record_audit_result")
    @patch("auditing.menu.analyze_wireless_capture")
    @patch("auditing.menu.inspect_capture")
    @patch("auditing.menu.load_audit_session")
    @patch(
        "builtins.input",
        side_effect=["test-session", "sample.pcap"],
    )
    def test_eapol_metadata_is_saved_without_raw_key_material(
        self, user_input, load, inspect, analyze, record
    ):
        load.return_value = {
            "status": "LOADED",
            "session": make_session(),
        }
        inspect.return_value = {
            "status": "ANALYZED",
            "filename": "sample.pcap",
            "packet_count": 4,
            "wireless_frame_count": 4,
        }
        analyze.return_value = {
            "status": "ANALYZED",
            "network_count": 1,
            "networks": [],
            "handshake_analysis": {
                "status": "EAPOL_KEY_FRAMES_FOUND",
                "total_eapol_key_frames": 4,
                "unassociated_frames": 0,
                "unclassified_frames": 0,
                "networks": [{
                    "bssid": "02:11:22:33:44:55",
                    "message_counts": {
                        "M1": 1, "M2": 1, "M3": 1, "M4": 1,
                    },
                    "message_types_observed": ["M1", "M2", "M3", "M4"],
                    "message_types_missing": [],
                    "assessment": "ALL_FOUR_TYPES_OBSERVED_NOT_CORRELATED",
                    "all_four_message_types_observed": True,
                    "unclassified_frames": 0,
                }],
            },
        }
        record.return_value = {
            "status": "SAVED",
            "result_id": "test-result",
        }

        analyze_capture_menu()

        record.assert_called_once()
        args = record.call_args.args
        self.assertEqual(args[1], "OFFLINE_CAPTURE_ANALYSIS")

        findings = args[2]
        summary = next(
            item for item in findings
            if item["category"] == "EAPOL_CAPTURE_SUMMARY"
        )
        network = next(
            item for item in findings
            if item["category"] == "EAPOL_HANDSHAKE_OBSERVATION"
        )

        self.assertEqual(summary["total_eapol_key_frames"], 4)
        self.assertFalse(summary["raw_payload_stored"])
        self.assertFalse(summary["sensitive_key_material_stored"])

        self.assertEqual(network["message_types_observed"], ["M1", "M2", "M3", "M4"])
        self.assertEqual(
            network["assessment"],
            "ALL_FOUR_TYPES_OBSERVED_NOT_CORRELATED",
        )
        self.assertFalse(network["raw_payload_stored"])
        self.assertFalse(network["sensitive_key_material_stored"])

        forbidden_fields = {
            "raw_payload", "eapol_payload", "key_mic",
            "key_nonce", "key_data", "password",
        }
        for finding in findings:
            self.assertTrue(forbidden_fields.isdisjoint(finding))


if __name__ == "__main__":
    unittest.main()
