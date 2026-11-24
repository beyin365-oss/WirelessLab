import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from auditing.audit_engine import record_audit_result


def make_session(permitted):
    expiry = datetime.now(timezone.utc) + timedelta(days=7)

    return {
        "session_id": "test-password-session",
        "target": "Owned test network",
        "scope": "Authorized password security assessment",
        "authorization_confirmed": True,
        "authorization": {
            "type": "OWNER",
            "target": "Owned test network",
            "scope": "Authorized password security assessment",
            "permitted_tests": permitted,
            "confirmed": True,
            "expires_at": expiry.isoformat(),
        },
    }


class PasswordAuditAuthorizationTests(unittest.TestCase):

    @patch("auditing.audit_engine.load_audit_session")
    def test_missing_password_permission_is_rejected(self, load):
        load.return_value = {
            "status": "LOADED",
            "session": make_session(["PASSIVE_DIAGNOSTICS"]),
        }

        result = record_audit_result(
            "test-password-session",
            "PASSWORD_SECURITY_AUDIT",
            [],
        )

        self.assertEqual(result["status"], "AUTHORIZATION_REQUIRED")
        self.assertEqual(result["authorization_status"], "BLOCKED")

    @patch("auditing.audit_engine.Path")
    @patch("auditing.audit_engine.load_audit_session")
    def test_permitted_password_audit_can_be_recorded(self, load, mock_path):
        load.return_value = {
            "status": "LOADED",
            "session": make_session(["PASSWORD_SECURITY_AUDIT"]),
        }

        mock_path.return_value.resolve.return_value.parent.parent = mock_path.return_value

        result = record_audit_result(
            "test-password-session",
            "PASSWORD_SECURITY_AUDIT",
            [{"status": "ASSESSED", "finding": "Test finding"}],
        )

        self.assertEqual(result["status"], "SAVED")


if __name__ == "__main__":
    unittest.main()
