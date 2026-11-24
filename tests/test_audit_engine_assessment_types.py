import unittest
from unittest.mock import patch

from auditing.audit_engine import record_audit_result


class AuditAssessmentTypeTests(unittest.TestCase):

    def setUp(self):
        self.session = {
            "session_id": "test-session",
            "authorization_confirmed": True,
        }

    @patch("auditing.audit_engine.validate_authorization")
    @patch("auditing.audit_engine.load_audit_session")
    def test_unknown_assessment_type_is_rejected(
        self, mock_load, mock_authorize
    ):
        mock_load.return_value = {
            "status": "LOADED",
            "session": self.session,
        }

        result = record_audit_result(
            "test-session",
            "UNRECOGNIZED_ASSESSMENT",
            [],
        )

        self.assertEqual(
            result["status"],
            "UNSUPPORTED_ASSESSMENT_TYPE",
        )
        mock_authorize.assert_not_called()

    @patch("auditing.audit_engine.validate_authorization")
    @patch("auditing.audit_engine.load_audit_session")
    def test_known_assessment_types_require_correct_permissions(
        self, mock_load, mock_authorize
    ):
        mock_load.return_value = {
            "status": "LOADED",
            "session": self.session,
        }
        mock_authorize.return_value = {
            "status": "BLOCKED",
            "reason": "Test authorization block",
        }

        expected = {
            "PASSIVE_ASSESSMENT": "PASSIVE_DIAGNOSTICS",
            "INJECTION_READINESS": "CONTROLLED_INJECTION_VERIFICATION",
            "OFFLINE_CAPTURE_ANALYSIS": "OFFLINE_CAPTURE_ANALYSIS",
            "PASSWORD_SECURITY_AUDIT": "PASSWORD_SECURITY_AUDIT",
            "ROUTER_CONFIGURATION_AUDIT": "ROUTER_CONFIGURATION_AUDIT",
            "SAVED_CREDENTIAL_RECOVERY": "SAVED_CREDENTIAL_RECOVERY",
        }

        for assessment_type, required_test in expected.items():
            with self.subTest(assessment_type=assessment_type):
                mock_authorize.reset_mock()

                result = record_audit_result(
                    "test-session",
                    assessment_type,
                    [],
                )

                self.assertEqual(
                    result["status"],
                    "AUTHORIZATION_REQUIRED",
                )
                mock_authorize.assert_called_once_with(
                    self.session,
                    required_test=required_test,
                )


if __name__ == "__main__":
    unittest.main()
