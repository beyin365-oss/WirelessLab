import json
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from auditing.dashboard import get_audit_dashboard_data


class TestAuditDashboard(unittest.TestCase):

    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory()
        self.results_directory = Path(self.temp_directory.name)

        self.session = {
            "session_id": "session-1",
            "target": "Authorized Test Router",
            "scope": "Isolated lab",
            "authorization_confirmed": True,
            "status": "PLANNED",
            "created_at": "2026-11-24T10:00:00+00:00",
            "authorization": {
                "type": "OWNER",
                "target": "Authorized Test Router",
                "scope": "Isolated lab",
                "permitted_tests": ["OFFLINE_CAPTURE_ANALYSIS"],
                "confirmed": True,
                "expires_at": "2027-01-01T00:00:00+00:00",
            },
        }

        self.patches = [
            patch(
                "auditing.dashboard.RESULTS_DIRECTORY",
                self.results_directory,
            ),
            patch(
                "auditing.dashboard.load_audit_result",
                side_effect=self.load_test_result,
            ),
            patch(
                "auditing.dashboard.list_audit_sessions",
                return_value={
                    "status": "AVAILABLE",
                    "count": 1,
                    "sessions": [self.session],
                },
            ),
            patch(
                "auditing.dashboard.validate_authorization",
                return_value={"status": "AUTHORIZED"},
            ),
        ]

        for item in self.patches:
            item.start()

    def load_test_result(self, result_id):
        result_path = self.results_directory / f"{result_id}.json"

        try:
            with result_path.open("r", encoding="utf-8") as file:
                result = json.load(file)
        except (OSError, json.JSONDecodeError):
            return {"status": "RESULT_READ_ERROR"}

        if not isinstance(result, dict):
            return {"status": "INVALID_RESULT"}

        if result.get("result_id") != result_id:
            return {"status": "INVALID_RESULT"}

        return {"status": "LOADED", "result": result}

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()

        self.temp_directory.cleanup()

    def write_result(self, result_id, session_id="session-1"):
        result = {
            "result_id": result_id,
            "session_id": session_id,
            "assessment_type": "OFFLINE_CAPTURE_ANALYSIS",
            "findings": [
                {"category": "TEST", "severity": "HIGH"},
                {"category": "TEST", "severity": "LOW"},
            ],
            "finding_count": 2,
            "metadata": {},
            "recorded_at": "2026-11-24T11:00:00+00:00",
        }

        with (self.results_directory / f"{result_id}.json").open(
            "w", encoding="utf-8"
        ) as file:
            json.dump(result, file)

    def write_custom_result(self, result_id, assessment_type, findings, metadata=None):
        result = {
            "result_id": result_id,
            "session_id": "session-1",
            "assessment_type": assessment_type,
            "findings": findings,
            "finding_count": len(findings),
            "metadata": metadata or {},
            "recorded_at": "2026-11-24T12:00:00+00:00",
        }
        with (self.results_directory / f"{result_id}.json").open(
            "w", encoding="utf-8"
        ) as file:
            json.dump(result, file)

    def test_dashboard_extracts_offline_handshake_evidence(self):
        from auditing.dashboard import get_session_drilldown

        result_id = "66666666-6666-4666-8666-666666666666"
        self.write_custom_result(
            result_id,
            "OFFLINE_CAPTURE_ANALYSIS",
            [
                {
                    "category": "EAPOL_CAPTURE_SUMMARY",
                    "status": "EAPOL_KEY_FRAMES_FOUND",
                    "total_eapol_key_frames": 4,
                },
                {
                    "category": "EAPOL_HANDSHAKE_OBSERVATION",
                    "bssid": "02:11:22:33:44:55",
                    "message_counts": {
                        "M1": 1, "M2": 1, "M3": 1, "M4": 1
                    },
                    "message_types_observed": ["M1", "M2", "M3", "M4"],
                    "message_types_missing": [],
                    "assessment": "ALL_FOUR_TYPES_OBSERVED_NOT_CORRELATED",
                },
            ],
        )

        detail = get_session_drilldown("session-1")
        evidence = detail["results"][0]["handshake_evidence"]

        self.assertEqual(evidence["source"], "OFFLINE")
        self.assertEqual(evidence["total_eapol_key_frames"], 4)
        self.assertEqual(len(evidence["networks"]), 1)
        self.assertEqual(
            evidence["networks"][0]["bssid"],
            "02:11:22:33:44:55",
        )
        self.assertEqual(
            evidence["networks"][0]["message_counts"]["M4"], 1
        )
        self.assertIn("do not prove", evidence["correlation_note"])

    def test_dashboard_extracts_live_handshake_evidence(self):
        from auditing.dashboard import get_session_drilldown

        result_id = "77777777-7777-4777-8777-777777777777"
        self.write_custom_result(
            result_id,
            "LIVE_PASSIVE_HANDSHAKE_MONITORING",
            [
                {
                    "category": "LIVE_EAPOL_MONITOR_SUMMARY",
                    "status": "EAPOL_KEY_FRAMES_FOUND",
                    "total_eapol_key_frames": 1,
                },
                {
                    "category": "LIVE_EAPOL_NETWORK_OBSERVATION",
                    "bssid": "02:11:22:33:44:55",
                    "message_counts": {
                        "M1": 1, "M2": 0, "M3": 0, "M4": 0
                    },
                    "message_types_observed": ["M1"],
                    "message_types_missing": ["M2", "M3", "M4"],
                    "assessment": "PARTIAL_HANDSHAKE_EVIDENCE",
                },
            ],
            metadata={
                "monitor_status": "EAPOL_KEY_FRAMES_FOUND",
                "raw_payload_stored": False,
                "sensitive_key_material_stored": False,
            },
        )

        detail = get_session_drilldown("session-1")
        evidence = detail["results"][0]["handshake_evidence"]

        self.assertEqual(evidence["source"], "LIVE")
        self.assertEqual(evidence["total_eapol_key_frames"], 1)
        self.assertEqual(
            evidence["networks"][0]["message_types_missing"],
            ["M2", "M3", "M4"],
        )

    def test_dashboard_does_not_expose_sensitive_handshake_fields(self):
        from auditing.dashboard import get_session_drilldown

        result_id = "88888888-8888-4888-8888-888888888888"
        sentinel = "SENSITIVE_PAYLOAD_TEST_SENTINEL"

        self.write_custom_result(
            result_id,
            "LIVE_PASSIVE_HANDSHAKE_MONITORING",
            [
                {
                    "category": "LIVE_EAPOL_NETWORK_OBSERVATION",
                    "bssid": "02:11:22:33:44:55",
                    "message_counts": {"M1": 1},
                    "message_types_observed": ["M1"],
                    "message_types_missing": ["M2", "M3", "M4"],
                    "assessment": "PARTIAL_HANDSHAKE_EVIDENCE",
                    "raw_payload": sentinel,
                    "mic": sentinel,
                    "nonce": sentinel,
                    "key_data": sentinel,
                },
            ],
        )

        detail = get_session_drilldown("session-1")

        self.assertEqual(detail["status"], "AVAILABLE")
        self.assertNotIn(sentinel, repr(detail))
        self.assertNotIn("raw_payload", repr(detail))
        self.assertNotIn("key_data", repr(detail))

    def test_dashboard_keeps_live_and_offline_evidence_separate(self):
        from auditing.dashboard import get_session_drilldown

        self.write_custom_result(
            "99999999-9999-4999-8999-999999999991",
            "OFFLINE_CAPTURE_ANALYSIS",
            [{
                "category": "EAPOL_CAPTURE_SUMMARY",
                "total_eapol_key_frames": 4,
            }],
        )
        self.write_custom_result(
            "99999999-9999-4999-8999-999999999992",
            "LIVE_PASSIVE_HANDSHAKE_MONITORING",
            [{
                "category": "LIVE_EAPOL_MONITOR_SUMMARY",
                "total_eapol_key_frames": 2,
            }],
        )

        detail = get_session_drilldown("session-1")
        evidence = [
            result["handshake_evidence"]
            for result in detail["results"]
            if result["handshake_evidence"] is not None
        ]

        self.assertEqual(len(evidence), 2)
        self.assertEqual(
            {item["source"] for item in evidence},
            {"LIVE", "OFFLINE"},
        )
        self.assertEqual(
            sorted(item["total_eapol_key_frames"] for item in evidence),
            [2, 4],
        )


    def test_dashboard_aggregates_sessions_results_and_findings(self):
        self.write_result(
            "11111111-1111-4111-8111-111111111111"
        )

        dashboard = get_audit_dashboard_data()

        self.assertEqual(dashboard["status"], "AVAILABLE")
        self.assertEqual(dashboard["totals"]["sessions"], 1)
        self.assertEqual(dashboard["totals"]["authorized_sessions"], 1)
        self.assertEqual(dashboard["totals"]["results"], 1)
        self.assertEqual(dashboard["totals"]["findings"], 2)
        self.assertEqual(dashboard["totals"]["severity"]["HIGH"], 1)
        self.assertEqual(dashboard["totals"]["severity"]["LOW"], 1)

        session = dashboard["sessions"][0]
        self.assertEqual(session["assessment_count"], 1)
        self.assertEqual(session["finding_count"], 2)

    def test_dashboard_counts_orphaned_results(self):
        self.write_result(
            "22222222-2222-4222-8222-222222222222",
            session_id="missing-session",
        )

        dashboard = get_audit_dashboard_data()

        self.assertEqual(dashboard["totals"]["orphaned_results"], 1)
        self.assertEqual(dashboard["totals"]["results"], 0)

    def test_dashboard_ignores_unreadable_result_files(self):
        bad_file = self.results_directory / (
            "33333333-3333-4333-8333-333333333333.json"
        )
        bad_file.write_text("{invalid json", encoding="utf-8")

        dashboard = get_audit_dashboard_data()

        self.assertEqual(dashboard["status"], "AVAILABLE")
        self.assertEqual(dashboard["totals"]["unreadable_results"], 1)

    def test_dashboard_reports_authorization_status(self):
        with patch(
            "auditing.dashboard.validate_authorization",
            return_value={
                "status": "EXPIRED",
                "reason": "Authorization has expired.",
            },
        ):
            dashboard = get_audit_dashboard_data()

        self.assertEqual(dashboard["totals"]["expired_sessions"], 1)
        self.assertEqual(
            dashboard["sessions"][0]["authorization_status"],
            "EXPIRED",
        )


    def test_session_drilldown_returns_complete_history(self):
        from auditing.dashboard import get_session_drilldown

        result_id = "44444444-4444-4444-8444-444444444444"
        self.write_result(result_id)

        detail = get_session_drilldown("session-1")

        self.assertEqual(detail["status"], "AVAILABLE")
        self.assertEqual(detail["total_assessments"], 1)
        self.assertEqual(detail["total_findings"], 2)
        self.assertEqual(
            detail["results"][0]["assessment_type"],
            "OFFLINE_CAPTURE_ANALYSIS",
        )

    def test_session_drilldown_rejects_unknown_session(self):
        from auditing.dashboard import get_session_drilldown

        detail = get_session_drilldown("unknown-session")

        self.assertEqual(detail["status"], "SESSION_NOT_FOUND")

    def test_session_drilldown_preserves_finding_details(self):
        from auditing.dashboard import get_session_drilldown

        result_id = "55555555-5555-4555-8555-555555555555"
        self.write_result(result_id)

        detail = get_session_drilldown("session-1")
        finding = detail["results"][0]["findings"][0]

        self.assertEqual(finding["category"], "TEST")
        self.assertEqual(finding["severity"], "HIGH")
        self.assertIn("observation", finding)


if __name__ == "__main__":
    unittest.main()
