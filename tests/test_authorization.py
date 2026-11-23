import unittest
from datetime import datetime, timedelta, timezone

from auditing.authorization import validate_authorization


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
                "PASSIVE_DIAGNOSTICS",
                "CONTROLLED_INJECTION_VERIFICATION",
            ],
            "confirmed": True,
            "expires_at": expiry,
        },
    }


class AuthorizationTests(unittest.TestCase):

    def test_valid_authorization_passes(self):
        result = validate_authorization(make_session())
        self.assertEqual(result["status"], "AUTHORIZED")

    def test_missing_authorization_is_blocked(self):
        session = make_session()
        session.pop("authorization")

        result = validate_authorization(session)
        self.assertEqual(result["status"], "BLOCKED")

    def test_unconfirmed_authorization_is_blocked(self):
        session = make_session()
        session["authorization"]["confirmed"] = False

        result = validate_authorization(session)
        self.assertEqual(result["status"], "BLOCKED")

    def test_scope_mismatch_is_blocked(self):
        session = make_session()
        session["authorization"]["scope"] = "Different network"

        result = validate_authorization(session)
        self.assertEqual(result["status"], "BLOCKED")

    def test_target_mismatch_is_blocked(self):
        session = make_session()
        session["authorization"]["target"] = "Different target"

        result = validate_authorization(session)
        self.assertEqual(result["status"], "BLOCKED")

    def test_expired_authorization_is_rejected(self):
        session = make_session()
        session["authorization"]["expires_at"] = (
            datetime.now(timezone.utc) - timedelta(days=1)
        ).isoformat()

        result = validate_authorization(session)
        self.assertEqual(result["status"], "EXPIRED")

    def test_unpermitted_test_is_blocked(self):
        result = validate_authorization(
            make_session(),
            required_test="CONTROLLED_INJECTION_VERIFICATION"
        )
        self.assertEqual(result["status"], "AUTHORIZED")

        result = validate_authorization(
            make_session(),
            required_test="UNRECOGNIZED_TEST"
        )
        self.assertEqual(result["status"], "BLOCKED")

    def test_invalid_authorization_type_is_blocked(self):
        session = make_session()
        session["authorization"]["type"] = "UNKNOWN"

        result = validate_authorization(session)
        self.assertEqual(result["status"], "BLOCKED")


if __name__ == "__main__":
    unittest.main()
