import unittest
from datetime import date

from wireless.injection.capability_verification import (
    build_adapter_evidence,
)
from wireless.evidence_manager import validate_evidence


class AdapterEvidenceTests(unittest.TestCase):

    def make_adapter(self, runtime_status="NOT_VERIFIED"):
        return {
            "source": "SYSTEM_INTERFACE",
            "interface": "wlan0",
            "chipset_identification": {
                "status": "IDENTIFIED",
                "chipset": "Example chipset",
            },
            "driver_compatibility": {
                "status": "DATABASE_NAME_MATCH",
                "reason": "Driver name matches database.",
            },
            "monitor_mode": {
                "status": "DRIVER_REPORTED",
                "reason": "Driver reports monitor support.",
            },
            "monitor_mode_runtime_observation": {
                "runtime_status": runtime_status,
                "interface": "wlan0",
                "observed_type": "monitor",
                "evidence_source": "iw dev interface info",
                "reason": "Current interface state observed.",
            },
            "packet_injection": {
                "status": "VERIFIED",
            },
        }

    def test_database_and_driver_reports_are_not_verified(self):
        records = build_adapter_evidence(self.make_adapter())
        statuses = {item["capability"]: item["status"] for item in records}

        self.assertEqual(statuses["chipset_identification"], "NOT_VERIFIED")
        self.assertEqual(statuses["driver_compatibility"], "NOT_VERIFIED")
        self.assertEqual(statuses["monitor_mode_support"], "NOT_VERIFIED")

    def test_current_monitor_observation_is_separate(self):
        records = build_adapter_evidence(
            self.make_adapter("VERIFIED")
        )
        statuses = {item["capability"]: item["status"] for item in records}

        self.assertEqual(
            statuses["current_monitor_mode_state"], "VERIFIED"
        )
        self.assertEqual(statuses["packet_injection"], "NOT_VERIFIED")

    def test_monitor_evidence_rejects_interface_mismatch(self):
        adapter = self.make_adapter("VERIFIED")
        adapter["monitor_mode_runtime_observation"]["interface"] = "wlan1"

        records = build_adapter_evidence(adapter)
        evidence = next(
            item for item in records
            if item["capability"] == "current_monitor_mode_state"
        )
        self.assertEqual(evidence["status"], "NOT_VERIFIED")

    def test_monitor_evidence_rejects_wrong_interface_type(self):
        adapter = self.make_adapter("VERIFIED")
        adapter["monitor_mode_runtime_observation"]["observed_type"] = "managed"

        records = build_adapter_evidence(adapter)
        evidence = next(
            item for item in records
            if item["capability"] == "current_monitor_mode_state"
        )
        self.assertEqual(evidence["status"], "NOT_VERIFIED")

    def test_monitor_evidence_rejects_wrong_source(self):
        adapter = self.make_adapter("VERIFIED")
        adapter["monitor_mode_runtime_observation"]["evidence_source"] = "UNKNOWN"

        records = build_adapter_evidence(adapter)
        evidence = next(
            item for item in records
            if item["capability"] == "current_monitor_mode_state"
        )
        self.assertEqual(evidence["status"], "NOT_VERIFIED")

    def test_packet_injection_never_inherits_database_status(self):
        records = build_adapter_evidence(self.make_adapter("VERIFIED"))
        injection = next(
            item for item in records
            if item["capability"] == "packet_injection"
        )

        self.assertEqual(injection["status"], "NOT_VERIFIED")

    def test_all_evidence_records_are_valid(self):
        records = build_adapter_evidence(
            self.make_adapter("VERIFIED")
        )

        for record in records:
            self.assertTrue(validate_evidence(record), record)

    def test_missing_adapter_returns_empty_evidence(self):
        self.assertEqual(build_adapter_evidence(None), [])


if __name__ == "__main__":
    unittest.main()
