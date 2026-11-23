import unittest
from unittest.mock import patch

from wireless.injection.capability_verification import (
    collect_injection_capability_verification
)


class CapabilityVerificationTests(unittest.TestCase):

    @patch(
        "wireless.injection.capability_verification.build_adapter_inventory",
        return_value=[]
    )
    @patch(
        "wireless.injection.capability_verification.inspect_connected_usb_devices",
        return_value={"status": "ASSESSED", "results": [], "devices": []}
    )
    @patch(
        "wireless.injection.capability_verification.collect_capability_assessment"
    )
    def test_readiness_is_not_evaluated(
        self, collect, usb, inventory
    ):
        collect.return_value = {
            "interfaces": {"wireless_interfaces": {"status": "ASSESSED"}},
            "driver_information": {"status": "ASSESSED", "drivers": []},
            "monitor_mode": {"status": "VERIFIED"},
            "packet_injection": {"status": "VERIFIED"}
        }

        result = collect_injection_capability_verification()

        self.assertFalse(result["injection_ready"])
        self.assertEqual(result["readiness_status"], "NOT_EVALUATED")
        self.assertEqual(result["transmission_test"], "NOT_TESTED")

    @patch(
        "wireless.injection.capability_verification.build_adapter_inventory"
    )
    @patch(
        "wireless.injection.capability_verification.inspect_connected_usb_devices",
        return_value={"status": "ASSESSED", "results": [], "devices": []}
    )
    @patch(
        "wireless.injection.capability_verification.collect_capability_assessment"
    )
    def test_adapter_inventory_is_preserved(
        self, collect, usb, inventory
    ):
        expected = [{
            "source": "SYSTEM_INTERFACE",
            "interface": "wlan0",
            "identity_status": "IDENTIFIED"
        }]
        inventory.return_value = expected
        collect.return_value = {
            "interfaces": {"wireless_interfaces": {}},
            "driver_information": {"drivers": []},
            "monitor_mode": {"status": "NOT_VERIFIED"},
            "packet_injection": {"status": "NOT_VERIFIED"}
        }

        result = collect_injection_capability_verification()

        self.assertEqual(result["adapter_inventory"], expected)
        inventory.assert_called_once()

    @patch(
        "wireless.injection.capability_verification.build_adapter_inventory",
        return_value=[]
    )
    @patch(
        "wireless.injection.capability_verification.inspect_connected_usb_devices",
        return_value={"status": "ASSESSED", "results": [], "devices": []}
    )
    @patch(
        "wireless.injection.capability_verification.collect_capability_assessment"
    )
    def test_positive_capability_statuses_do_not_claim_readiness(
        self, collect, usb, inventory
    ):
        collect.return_value = {
            "interfaces": {"wireless_interfaces": {}},
            "driver_information": {
                "drivers": [{"status": "AVAILABLE"}]
            },
            "monitor_mode": {"status": "VERIFIED"},
            "packet_injection": {"status": "VERIFIED"}
        }

        result = collect_injection_capability_verification()

        self.assertFalse(result["injection_ready"])
        self.assertEqual(result["readiness_status"], "NOT_EVALUATED")



    @patch(
        "wireless.injection.capability_verification.build_adapter_inventory"
    )
    @patch(
        "wireless.injection.capability_verification.inspect_connected_usb_devices",
        return_value={"status": "ASSESSED", "results": [], "devices": []},
    )
    @patch(
        "wireless.injection.capability_verification.collect_capability_assessment"
    )
    def test_monitor_assessment_is_preserved(
        self, collect, usb, inventory
    ):
        assessment = {
            "status": "SUPPORTED_NOT_VERIFIED_ACTIVE",
            "interface": "wlan0",
            "support_status": "DRIVER_REPORTED",
            "runtime_status": "NOT_VERIFIED",
            "transition_test": "NOT_TESTED",
            "reason": "Monitor mode is advertised but not verified active.",
        }

        inventory.return_value = [{
            "source": "SYSTEM_INTERFACE",
            "interface": "wlan0",
            "hardware_id": "0bda:8812",
            "monitor_mode_assessment": assessment,
        }]

        collect.return_value = {
            "interfaces": {"wireless_interfaces": {}},
            "driver_information": {"drivers": []},
            "monitor_mode": {"status": "NOT_VERIFIED"},
            "packet_injection": {"status": "NOT_VERIFIED"},
        }

        result = collect_injection_capability_verification()

        self.assertEqual(
            result["adapter_evidence"][0]["monitor_mode_assessment"],
            assessment,
        )
        self.assertEqual(
            result["adapter_evidence"][0]["monitor_mode_assessment"]["runtime_status"],
            "NOT_VERIFIED",
        )

if __name__ == "__main__":
    unittest.main()
