import json
import tempfile
import unittest
import uuid

from pathlib import Path
from unittest.mock import patch

from auditing import reporting


class TestUnifiedAuditReport(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)

        self.session_id = str(uuid.uuid4())
        self.result_id = str(uuid.uuid4())

        self.session = {
            "session_id": self.session_id,
            "target": "Test Access Point",
            "scope": "Owned test network",
            "authorization_confirmed": True,
            "authorization": {
                "type": "OWNER",
                "target": "Test Access Point",
                "scope": "Owned test network",
                "confirmed": True,
                "permitted_tests": [
                    "PASSIVE_DIAGNOSTICS"
                ],
                "expires_at": "2099-01-01T00:00:00+00:00",
            },
            "status": "PLANNED",
            "created_at": "2026-11-24T10:00:00+00:00",
        }

        self.result = {
            "result_id": self.result_id,
            "session_id": self.session_id,
            "assessment_type": "PASSIVE_ASSESSMENT",
            "recorded_at": "2026-11-24T10:10:00+00:00",
            "metadata": {"source": "test"},
            "findings": [
                {
                    "category": "INTERFACE",
                    "observation": "Interface access restricted",
                    "severity": "INFO",
                },
                {
                    "category": "HARDWARE",
                    "observation": "Compatibility not verified",
                    "severity": "WARNING",
                },
            ],
        }

        (self.directory / f"{self.result_id}.json").write_text(
            json.dumps(self.result),
            encoding="utf-8",
        )

        self.session_patch = patch.object(
            reporting,
            "load_audit_session",
            return_value={
                "status": "LOADED",
                "session": self.session,
            },
        )

        self.results_patch = patch.object(
            reporting,
            "RESULTS_DIRECTORY",
            self.directory,
        )

        self.session_patch.start()
        self.results_patch.start()

    def tearDown(self):
        patch.stopall()
        self.temp.cleanup()

    def test_report_contains_session_and_authorization(self):
        report = reporting.build_unified_audit_report(
            self.session_id
        )

        self.assertEqual(report["status"], "AVAILABLE")
        self.assertEqual(
            report["session"]["session_id"],
            self.session_id,
        )
        self.assertEqual(
            report["authorization"]["current_status"],
            "AUTHORIZED",
        )
        self.assertFalse(
            report["authorization"]["history_available"]
        )

    def test_report_groups_findings_by_severity(self):
        report = reporting.build_unified_audit_report(
            self.session_id
        )

        self.assertEqual(report["summary"]["assessment_count"], 1)
        self.assertEqual(report["summary"]["finding_count"], 2)
        self.assertEqual(
            report["summary"]["severity_counts"]["INFO"],
            1,
        )
        self.assertEqual(
            report["summary"]["severity_counts"]["WARNING"],
            1,
        )

    def test_report_preserves_environment_evidence(self):
        report = reporting.build_unified_audit_report(
            self.session_id
        )

        self.assertEqual(len(report["environment_evidence"]), 1)
        self.assertIn(
            "not verified",
            report["environment_evidence"][0]["finding"][
                "observation"
            ].lower(),
        )

    def test_report_does_not_export_sensitive_fields(self):
        self.result["findings"].append({
            "category": "SECRET_TEST",
            "severity": "INFO",
            "password": "example-secret",
            "raw_payload": "sensitive-data",
            "raw_payload_stored": False,
        })

        (self.directory / f"{self.result_id}.json").write_text(
            json.dumps(self.result),
            encoding="utf-8",
        )

        report = reporting.build_unified_audit_report(
            self.session_id
        )

        serialized = json.dumps(report)

        self.assertNotIn("example-secret", serialized)
        self.assertNotIn("sensitive-data", serialized)
        self.assertIn("raw_payload_stored", serialized)

    def test_report_counts_unreadable_files(self):
        (self.directory / "broken.json").write_text(
            "{invalid-json",
            encoding="utf-8",
        )

        report = reporting.build_unified_audit_report(
            self.session_id
        )

        self.assertEqual(
            report["summary"]["unreadable_result_files"],
            1,
        )

    def test_report_ignores_results_from_other_sessions(self):
        other_id = str(uuid.uuid4())
        other_result = dict(self.result)
        other_result["result_id"] = other_id
        other_result["session_id"] = str(uuid.uuid4())

        (self.directory / f"{other_id}.json").write_text(
            json.dumps(other_result),
            encoding="utf-8",
        )

        report = reporting.build_unified_audit_report(
            self.session_id
        )

        self.assertEqual(report["summary"]["assessment_count"], 1)

    def test_report_preserves_legacy_missing_authorization(self):
        self.session.pop("authorization")

        report = reporting.build_unified_audit_report(
            self.session_id
        )

        self.assertEqual(
            report["authorization"]["current_status"],
            "BLOCKED",
        )
        self.assertIsNone(
            report["authorization"]["stored_record"]
        )

    def test_export_creates_json_without_overwriting(self):
        output = self.directory / "report.json"

        first = reporting.export_unified_audit_report(
            self.session_id,
            output,
        )

        second = reporting.export_unified_audit_report(
            self.session_id,
            output,
        )

        self.assertEqual(first["status"], "EXPORTED")
        self.assertEqual(second["status"], "REPORT_ALREADY_EXISTS")

        exported = json.loads(output.read_text(encoding="utf-8"))

        self.assertEqual(
            exported["report_type"],
            "UNIFIED_WIRELESS_AUDIT_REPORT",
        )


if __name__ == "__main__":
    unittest.main()
