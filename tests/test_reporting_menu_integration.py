import unittest
from unittest.mock import patch

from auditing import dashboard, menu


class TestReportingMenuIntegration(unittest.TestCase):

    def test_dashboard_offers_report_export(self):
        detail = {
            "status": "AVAILABLE",
            "session": {
                "target": "Test Router",
                "session_id": "session-1",
                "scope": "Isolated lab",
                "session_status": "PLANNED",
                "authorization_status": "AUTHORIZED",
                "authorization_reason": "",
            },
            "results": [],
            "total_assessments": 0,
            "total_findings": 0,
        }

        with patch(
            "auditing.dashboard.get_session_drilldown",
            return_value=detail,
        ), patch(
            "builtins.input",
            return_value="y",
        ), patch(
            "auditing.reporting.export_unified_audit_report",
            return_value={
                "status": "EXPORTED",
                "path": "/tmp/session-report.json",
            },
        ) as export_report:

            result = dashboard.display_session_drilldown("session-1")

        self.assertEqual(result["status"], "AVAILABLE")
        export_report.assert_called_once_with("session-1")

    def test_dashboard_does_not_export_when_declined(self):
        detail = {
            "status": "AVAILABLE",
            "session": {
                "target": "Test Router",
                "session_id": "session-1",
                "scope": "Isolated lab",
                "session_status": "PLANNED",
                "authorization_status": "AUTHORIZED",
                "authorization_reason": "",
            },
            "results": [],
            "total_assessments": 0,
            "total_findings": 0,
        }

        with patch(
            "auditing.dashboard.get_session_drilldown",
            return_value=detail,
        ), patch(
            "builtins.input",
            return_value="n",
        ), patch(
            "auditing.reporting.export_unified_audit_report",
        ) as export_report:

            dashboard.display_session_drilldown("session-1")

        export_report.assert_not_called()

    def test_audit_menu_exports_selected_session(self):
        with patch(
            "builtins.input",
            return_value="session-1",
        ), patch(
            "auditing.reporting.export_unified_audit_report",
            return_value={
                "status": "EXPORTED",
                "path": "/tmp/session-report.json",
                "assessment_count": 3,
                "finding_count": 5,
            },
        ) as export_report:

            result = menu.export_unified_audit_report_menu()

        self.assertEqual(result["status"], "EXPORTED")
        export_report.assert_called_once_with("session-1")

    def test_audit_menu_handles_empty_session_id(self):
        with patch("builtins.input", return_value=""), patch(
            "auditing.reporting.export_unified_audit_report",
        ) as export_report:

            result = menu.export_unified_audit_report_menu()

        self.assertEqual(result["status"], "CANCELLED")
        export_report.assert_not_called()


if __name__ == "__main__":
    unittest.main()
