import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from wireless.injection.readiness import assess_injection_readiness
from wireless.injection.engine import prepare_injection_test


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


def adapter():
    return {
        "source": "SYSTEM_INTERFACE",
        "interface": "wlan0",
        "hardware_id": "1234:5678",
        "device_type": "WIRELESS_INTERFACE",
        "identity_status": "IDENTIFIED",
        "driver_compatibility": {
            "status": "VERIFIED",
            "runtime_status": "VERIFIED",
        },
        "monitor_mode": {
            "status": "VERIFIED",
            "runtime_status": "VERIFIED",
        },
        "monitor_mode_runtime_observation": {
            "source": "SYSTEM_INTERFACE",
            "runtime_status": "VERIFIED",
            "interface": "wlan0",
            "observed_type": "monitor",
            "evidence_source": "iw dev interface info",
        },
        "monitor_mode_assessment": {
            "status": "CURRENTLY_ACTIVE",
            "runtime_status": "VERIFIED",
            "interface": "wlan0",
        },
        "packet_injection": {
            "status": "VERIFIED",
            "runtime_status": "VERIFIED",
        },
        "runtime_monitor_mode": "VERIFIED",
        "runtime_packet_injection": "VERIFIED",
    }


def report(inventory):
    return {"adapter_inventory": inventory}


class InjectionReadinessGateTests(unittest.TestCase):

    @patch(
        "wireless.injection.readiness.load_audit_session",
        return_value={"status": "LOADED", "session": SESSION},
    )
    @patch("wireless.injection.readiness.collect_injection_capability_verification")
    def test_one_verified_adapter_passes(self, collect, load):
        collect.return_value = report([adapter()])

        result = assess_injection_readiness("test-session")

        self.assertTrue(result["injection_ready"])
        self.assertEqual(result["eligible_adapter_count"], 1)

    @patch(
        "wireless.injection.readiness.load_audit_session",
        return_value={"status": "LOADED", "session": SESSION},
    )
    @patch("wireless.injection.readiness.collect_injection_capability_verification")
    def test_unverified_adapter_is_blocked(self, collect, load):
        item = adapter()
        item["packet_injection"]["runtime_status"] = "NOT_TESTED"
        collect.return_value = report([item])

        result = assess_injection_readiness("test-session")

        self.assertFalse(result["injection_ready"])

    @patch(
        "wireless.injection.readiness.load_audit_session",
        return_value={"status": "LOADED", "session": SESSION},
    )
    @patch("wireless.injection.readiness.collect_injection_capability_verification")
    def test_usb_candidate_cannot_qualify(self, collect, load):
        item = adapter()
        item["source"] = "USB_DESCRIPTOR"
        collect.return_value = report([item])

        result = assess_injection_readiness("test-session")

        self.assertFalse(result["injection_ready"])

    @patch(
        "wireless.injection.readiness.load_audit_session",
        return_value={"status": "LOADED", "session": SESSION},
    )
    @patch("wireless.injection.readiness.collect_injection_capability_verification")
    def test_two_verified_adapters_require_disambiguation(self, collect, load):
        second = adapter()
        second["interface"] = "wlan1"
        second["hardware_id"] = "abcd:1234"
        second["monitor_mode_runtime_observation"]["interface"] = "wlan1"
        second["monitor_mode_assessment"]["interface"] = "wlan1"
        collect.return_value = report([adapter(), second])

        result = assess_injection_readiness("test-session")

        self.assertFalse(result["injection_ready"])

    @patch(
        "wireless.injection.readiness.load_audit_session",
        return_value={
            "status": "LOADED",
            "session": {
                **SESSION,
                "authorization_confirmed": False,
            },
        },
    )
    def test_authorization_required(self, load):
        result = assess_injection_readiness("test-session")

        self.assertEqual(result["status"], "AUTHORIZATION_REQUIRED")

    @patch("wireless.injection.readiness.load_audit_session")
    def test_expired_authorization_is_blocked(self, load):
        session = make_session()
        session["authorization"]["expires_at"] = (
            datetime.now(timezone.utc) - timedelta(days=1)
        ).isoformat()
        load.return_value = {"status": "LOADED", "session": session}

        result = assess_injection_readiness("test-session")

        self.assertEqual(result["status"], "AUTHORIZATION_REQUIRED")

    @patch("wireless.injection.readiness.load_audit_session")
    def test_missing_injection_permission_is_blocked(self, load):
        session = make_session()
        session["authorization"]["permitted_tests"] = [
            "PASSIVE_DIAGNOSTICS"
        ]
        load.return_value = {"status": "LOADED", "session": session}

        result = assess_injection_readiness("test-session")

        self.assertEqual(result["status"], "AUTHORIZATION_REQUIRED")

    @patch(
        "wireless.injection.readiness.load_audit_session",
        return_value={"status": "LOADED", "session": SESSION},
    )
    @patch("wireless.injection.readiness.collect_injection_capability_verification")
    def test_identified_hardware_without_verified_capabilities(
        self, collect, load
    ):
        item = adapter()
        item["packet_injection"]["runtime_status"] = "NOT_TESTED"
        collect.return_value = report([item])

        result = assess_injection_readiness("test-session")

        self.assertEqual(result["hardware_status"], "IDENTIFIED")
        self.assertFalse(result["injection_ready"])
        self.assertEqual(result["packet_injection"], "NOT_VERIFIED")

    @patch(
        "wireless.injection.engine.assess_injection_readiness",
        return_value={
            "status": "ASSESSED",
            "injection_ready": False,
            "reason": "Runtime checks incomplete.",
        },
    )
    def test_preparation_blocked_without_verified_hardware(self, assess):
        result = prepare_injection_test("test-session")

        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(
            result["packet_transmission_status"], "NOT_TESTED"
        )

    @patch(
        "wireless.injection.engine.assess_injection_readiness",
        return_value={
            "status": "ASSESSED",
            "injection_ready": True,
        },
    )
    def test_verified_hardware_only_eligible_for_review(self, assess):
        result = prepare_injection_test("test-session")

        self.assertEqual(
            result["status"], "ELIGIBLE_FOR_MANUAL_REVIEW"
        )
        self.assertEqual(
            result["packet_transmission_status"], "NOT_TESTED"
        )


if __name__ == "__main__":
    unittest.main()
