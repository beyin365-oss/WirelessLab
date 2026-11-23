import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from wireless.injection.results import save_injection_readiness


def make_session():
    expiry = (
        datetime.now(timezone.utc) + timedelta(days=7)
    ).isoformat()

    return {
        "session_id": "test-session",
        "target": "My authorized lab",
        "scope": "My isolated test network",
        "authorization_confirmed": True,
        "authorization": {
            "type": "OWNER",
            "target": "My authorized lab",
            "scope": "My isolated test network",
            "permitted_tests": [
                "CONTROLLED_INJECTION_VERIFICATION"
            ],
            "confirmed": True,
            "expires_at": expiry,
        },
    }


SESSION = make_session()

READINESS = {
    "status": "ASSESSED",
    "session_id": "test-session",
    "target": "My authorized lab",
    "scope": "My isolated test network",
    "authorization_confirmed": True,
    "injection_ready": True,
    "hardware_status": "IDENTIFIED",
    "driver_status": "VERIFIED",
    "monitor_mode": "VERIFIED",
    "packet_injection": "VERIFIED",
    "eligible_adapter_count": 1,
}


class InjectionResultsTests(unittest.TestCase):

    @patch("wireless.injection.results.record_audit_result")
    @patch("wireless.injection.results.assess_injection_readiness")
    @patch(
        "wireless.injection.results.load_audit_session",
        return_value={"status": "LOADED", "session": SESSION},
    )
    def test_valid_readiness_is_saved(self, load, assess, record):
        assess.return_value = READINESS
        record.return_value = {"status": "SAVED"}

        result = save_injection_readiness("test-session", READINESS)

        self.assertEqual(result["status"], "SAVED")
        record.assert_called_once()

    @patch("wireless.injection.results.load_audit_session")
    @patch("wireless.injection.results.assess_injection_readiness")
    def test_fabricated_readiness_is_rejected(self, assess, load):
        load.return_value = {"status": "LOADED", "session": SESSION}
        assess.return_value = {
            **READINESS,
            "injection_ready": False,
        }

        result = save_injection_readiness("test-session", READINESS)

        self.assertEqual(result["status"], "READINESS_NOT_VERIFIED")

    @patch("wireless.injection.results.load_audit_session")
    def test_session_mismatch_is_rejected(self, load):
        result = save_injection_readiness("another-session", READINESS)

        self.assertEqual(result["status"], "SESSION_MISMATCH")

    @patch("wireless.injection.results.load_audit_session")
    def test_unauthorized_session_is_rejected(self, load):
        session = make_session()
        session["authorization_confirmed"] = False
        load.return_value = {"status": "LOADED", "session": session}

        result = save_injection_readiness("test-session", READINESS)

        self.assertEqual(result["status"], "AUTHORIZATION_REQUIRED")

    @patch("wireless.injection.results.load_audit_session")
    def test_scope_mismatch_is_rejected(self, load):
        session = make_session()
        session["scope"] = "Different scope"
        load.return_value = {"status": "LOADED", "session": session}

        result = save_injection_readiness("test-session", READINESS)

        self.assertEqual(result["status"], "SESSION_SCOPE_MISMATCH")

    @patch("wireless.injection.results.load_audit_session")
    def test_missing_structured_authorization_is_rejected(self, load):
        session = make_session()
        session.pop("authorization")
        load.return_value = {"status": "LOADED", "session": session}

        result = save_injection_readiness("test-session", READINESS)

        self.assertEqual(result["status"], "AUTHORIZATION_REQUIRED")

    @patch("wireless.injection.results.load_audit_session")
    def test_missing_injection_permission_is_rejected(self, load):
        session = make_session()
        session["authorization"]["permitted_tests"] = [
            "PASSIVE_DIAGNOSTICS"
        ]
        load.return_value = {"status": "LOADED", "session": session}

        result = save_injection_readiness("test-session", READINESS)

        self.assertEqual(result["status"], "AUTHORIZATION_REQUIRED")


if __name__ == "__main__":
    unittest.main()
