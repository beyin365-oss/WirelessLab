import unittest
from unittest.mock import patch
from contextlib import redirect_stdout
from io import StringIO

import auditing.menu as menu


class Stage5MenuWorkflowTests(unittest.TestCase):

    @patch("auditing.menu.validate_authorization")
    @patch("auditing.menu.load_audit_session")
    @patch("builtins.input")
    @patch("auditing.menu.audit_router_config")
    def test_router_authorization_precedes_file_access(
        self, audit, user_input, load, authorize
    ):
        load.return_value = {
            "status": "LOADED",
            "session": {"session_id": "router-test"},
        }
        authorize.return_value = {"status": "BLOCKED"}
        user_input.return_value = "router-test"

        with redirect_stdout(StringIO()):
            menu.router_configuration_audit_menu()

        audit.assert_not_called()
        self.assertEqual(user_input.call_count, 1)

    @patch("auditing.menu.record_audit_result")
    @patch("auditing.menu.audit_router_config")
    @patch("auditing.menu.validate_authorization")
    @patch("auditing.menu.load_audit_session")
    @patch("builtins.input")
    def test_router_metadata_is_persisted(
        self, user_input, load, authorize, audit, record
    ):
        load.return_value = {
            "status": "LOADED",
            "session": {"session_id": "router-test"},
        }
        authorize.return_value = {"status": "AUTHORIZED"}
        user_input.side_effect = ["router-test", "router.json"]
        audit.return_value = {
            "status": "ANALYZED",
            "settings_inspected": ["wireless_security", "wps"],
            "finding_count": 0,
            "secrets_disclosed": False,
            "findings": [],
        }
        record.return_value = {
            "status": "SAVED",
            "result_id": "router-result",
        }

        with redirect_stdout(StringIO()):
            menu.router_configuration_audit_menu()

        kwargs = record.call_args.kwargs
        self.assertEqual(
            kwargs["metadata"]["settings_inspected"],
            ["wireless_security", "wps"],
        )
        self.assertEqual(kwargs["metadata"]["finding_count"], 0)
        self.assertFalse(kwargs["metadata"]["secrets_disclosed"])
        self.assertEqual(record.call_args.args[2], [])

    @patch("auditing.menu.getpass.getpass")
    @patch("auditing.menu.validate_authorization")
    @patch("auditing.menu.load_audit_session")
    @patch("builtins.input")
    def test_password_authorization_precedes_password_prompt(
        self, user_input, load, authorize, password_prompt
    ):
        load.return_value = {
            "status": "LOADED",
            "session": {"session_id": "password-test"},
        }
        authorize.return_value = {"status": "BLOCKED"}
        user_input.return_value = "password-test"

        with redirect_stdout(StringIO()):
            menu.password_assessment_menu()

        password_prompt.assert_not_called()

    @patch("auditing.menu.record_audit_result")
    @patch("auditing.menu.assess_password_strength")
    @patch("auditing.menu.getpass.getpass")
    @patch("auditing.menu.validate_authorization")
    @patch("auditing.menu.load_audit_session")
    @patch("builtins.input")
    def test_password_is_not_persisted(
        self, user_input, load, authorize, password_prompt,
        assess, record
    ):
        secret = "Private-Test-Password-928!"
        load.return_value = {
            "status": "LOADED",
            "session": {"session_id": "password-test"},
        }
        authorize.return_value = {"status": "AUTHORIZED"}
        user_input.return_value = "password-test"
        password_prompt.return_value = secret
        assess.return_value = {
            "status": "ASSESSED",
            "rating": "STRONG",
            "score": 95,
            "length": len(secret),
            "findings": [],
            "recommendations": [],
        }
        record.return_value = {
            "status": "SAVED",
            "result_id": "password-result",
        }

        with redirect_stdout(StringIO()):
            menu.password_assessment_menu()

        findings = record.call_args.args[2]
        self.assertNotIn(secret, repr(findings))
        self.assertFalse(findings[0]["password_disclosed"])
        self.assertNotIn("password", findings[0])

    @patch("auditing.menu.assess_credential_environment")
    @patch("auditing.menu.validate_authorization")
    @patch("auditing.menu.load_audit_session")
    @patch("builtins.input")
    def test_credential_authorization_precedes_export_access(
        self, user_input, load, authorize, environment
    ):
        load.return_value = {
            "status": "LOADED",
            "session": {"session_id": "credential-test"},
        }
        authorize.return_value = {"status": "BLOCKED"}
        user_input.return_value = "credential-test"

        with redirect_stdout(StringIO()):
            menu.saved_credential_recovery_menu()

        environment.assert_not_called()
        self.assertEqual(user_input.call_count, 1)

    @patch("auditing.menu.record_audit_result")
    @patch("auditing.menu.recover_from_export")
    @patch("auditing.menu.assess_credential_environment")
    @patch("auditing.menu.validate_authorization")
    @patch("auditing.menu.load_audit_session")
    @patch("builtins.input")
    def test_recovered_credentials_are_not_persisted(
        self, user_input, load, authorize, environment,
        recover, record
    ):
        secret = "Private-WiFi-Secret-123!"
        load.return_value = {
            "status": "LOADED",
            "session": {"session_id": "credential-test"},
        }
        authorize.return_value = {"status": "AUTHORIZED"}
        environment.return_value = {
            "status": "ENVIRONMENT_RESTRICTED",
            "reason": "Export-file recovery only.",
        }
        user_input.side_effect = [
            "credential-test",
            "owned-network.json",
            "NO",
        ]
        recover.return_value = {
            "status": "RECOVERED",
            "network_count": 1,
            "credentials": [{
                "ssid": "Owned Test Network",
                "credential": secret,
                "credential_available": True,
            }],
        }
        record.return_value = {
            "status": "SAVED",
            "result_id": "credential-result",
        }

        with redirect_stdout(StringIO()):
            menu.saved_credential_recovery_menu()

        findings = record.call_args.args[2]
        self.assertNotIn(secret, repr(findings))
        self.assertFalse(
            findings[0]["plaintext_credentials_stored"]
        )
        self.assertIsNone(
            recover.return_value["credentials"][0]["credential"]
        )


if __name__ == "__main__":
    unittest.main()
