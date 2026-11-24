import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from auditing.audit_engine import record_audit_result


def make_session(permitted):
    expiry = datetime.now(timezone.utc) + timedelta(days=7)

    return {
        "session_id": "test-router-session",
        "target": "Owned test router",
        "scope": "Authorized router configuration audit",
        "authorization_confirmed": True,
        "authorization": {
            "type": "OWNER",
            "target": "Owned test router",
            "scope": "Authorized router configuration audit",
            "permitted_tests": permitted,
            "confirmed": True,
            "expires_at": expiry.isoformat(),
        },
    }


class RouterAuditAuthorizationTests(unittest.TestCase):

    @patch("auditing.audit_engine.load_audit_session")
    def test_missing_router_permission_is_rejected(self, load):
        load.return_value = {
            "status": "LOADED",
            "session": make_session(["PASSIVE_DIAGNOSTICS"]),
        }

        result = record_audit_result(
            "test-router-session",
            "ROUTER_CONFIGURATION_AUDIT",
            [],
        )

        self.assertEqual(result["status"], "AUTHORIZATION_REQUIRED")
        self.assertEqual(result["authorization_status"], "BLOCKED")

    @patch("auditing.audit_engine.Path")
    @patch("auditing.audit_engine.load_audit_session")
    def test_permitted_router_audit_can_be_recorded(self, load, mock_path):
        load.return_value = {
            "status": "LOADED",
            "session": make_session(["ROUTER_CONFIGURATION_AUDIT"]),
        }

        mock_path.return_value.resolve.return_value.parent.parent = mock_path.return_value

        result = record_audit_result(
            "test-router-session",
            "ROUTER_CONFIGURATION_AUDIT",
            [{
                "category": "WPS_ENABLED",
                "severity": "MEDIUM",
                "observation": "WPS is enabled.",
                "recommendation": "Disable WPS if unnecessary.",
            }],
        )

        self.assertEqual(result["status"], "SAVED")


if __name__ == "__main__":
    unittest.main()
