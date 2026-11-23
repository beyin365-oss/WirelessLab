import unittest
from unittest.mock import patch

from wireless.hardware_database import validate_hardware_database
from wireless.chipset_identification import (
    normalize_usb_id,
    identify_chipset
)


VALID_RECORD = {
    "manufacturer": "Realtek",
    "chipset": "RTL8812AU",
    "source": "Test evidence",
    "verified_on": "2026-11-22",
    "confidence": "MEDIUM",
    "drivers": ["rtw88_8812au"],
    "driver_support": {"status": "NOT_VERIFIED"},
    "monitor_mode": {"status": "NOT_VERIFIED"},
    "packet_injection": {"status": "NOT_VERIFIED"},
    "kernel_compatibility": []
}


class HardwareDatabaseTests(unittest.TestCase):

    def test_valid_database_loads(self):
        result = validate_hardware_database({
            "0bda:8812": VALID_RECORD
        })
        self.assertEqual(result["status"], "VALID")
        self.assertIn("0bda:8812", result["database"])

    def test_invalid_hardware_id_rejected(self):
        result = validate_hardware_database({
            "invalid-id": VALID_RECORD
        })
        self.assertEqual(result["status"], "INVALID_DATABASE")

    def test_missing_chipset_rejected(self):
        record = dict(VALID_RECORD)
        record.pop("chipset")

        result = validate_hardware_database({
            "0bda:8812": record
        })
        self.assertEqual(result["status"], "INVALID_DATABASE")

    def test_invalid_capability_status_rejected(self):
        record = dict(VALID_RECORD)
        record["packet_injection"] = {"status": "SUPPORTED"}

        result = validate_hardware_database({
            "0bda:8812": record
        })
        self.assertEqual(result["status"], "INVALID_DATABASE")

    def test_missing_capability_defaults_to_unverified(self):
        record = dict(VALID_RECORD)
        record.pop("packet_injection")

        result = validate_hardware_database({
            "0bda:8812": record
        })

        self.assertEqual(result["status"], "VALID")
        self.assertEqual(
            result["database"]["0bda:8812"]["packet_injection"]["status"],
            "NOT_VERIFIED"
        )


class ChipsetIdentificationTests(unittest.TestCase):

    def test_normalize_usb_id(self):
        self.assertEqual(normalize_usb_id("0x0BDA"), "0bda")

    def test_invalid_usb_id(self):
        self.assertIsNone(normalize_usb_id("xyz"))

    def test_known_chipset_identified(self):
        with patch(
            "wireless.chipset_identification.load_hardware_database"
        ) as loader:
            loader.return_value = {
                "status": "VALID",
                "database": {"0bda:8812": VALID_RECORD},
                "errors": []
            }

            result = identify_chipset({
                "vendor_id": "0bda",
                "product_id": "8812"
            })

        self.assertEqual(result["status"], "IDENTIFIED")
        self.assertEqual(result["chipset"], "RTL8812AU")
        self.assertEqual(
            result["packet_injection"]["status"],
            "NOT_VERIFIED"
        )

    def test_unknown_chipset_remains_unverified(self):
        with patch(
            "wireless.chipset_identification.load_hardware_database"
        ) as loader:
            loader.return_value = {
                "status": "VALID",
                "database": {},
                "errors": []
            }

            result = identify_chipset({
                "vendor_id": "0cf3",
                "product_id": "9271"
            })

        self.assertEqual(result["status"], "NO_DATABASE_MATCH")
        self.assertEqual(
            result["packet_injection"]["status"],
            "NOT_VERIFIED"
        )



    def test_known_chipset_has_verified_identification_evidence(self):
        with patch(
            "wireless.chipset_identification.load_hardware_database"
        ) as loader:
            loader.return_value = {
                "status": "VALID",
                "database": {"0bda:8812": VALID_RECORD},
                "errors": []
            }

            result = identify_chipset({
                "vendor_id": "0bda",
                "product_id": "8812"
            })

        evidence = result["chipset_evidence"]
        self.assertEqual(evidence["capability"], "chipset_identification")
        self.assertEqual(evidence["status"], "VERIFIED")
        self.assertEqual(evidence["source"], "Test evidence")

    def test_unknown_chipset_has_unverified_evidence(self):
        with patch(
            "wireless.chipset_identification.load_hardware_database"
        ) as loader:
            loader.return_value = {
                "status": "VALID",
                "database": {},
                "errors": []
            }

            result = identify_chipset({
                "vendor_id": "0cf3",
                "product_id": "9271"
            })

        self.assertEqual(
            result["chipset_evidence"]["status"],
            "NOT_VERIFIED"
        )

    def test_future_database_date_cannot_verify_chipset(self):
        record = dict(VALID_RECORD)
        record["verified_on"] = "2099-01-01"

        with patch(
            "wireless.chipset_identification.load_hardware_database"
        ) as loader:
            loader.return_value = {
                "status": "VALID",
                "database": {"0bda:8812": record},
                "errors": []
            }

            result = identify_chipset({
                "vendor_id": "0bda",
                "product_id": "8812"
            })

        self.assertEqual(
            result["chipset_evidence"]["status"],
            "NOT_VERIFIED"
        )

if __name__ == "__main__":
    unittest.main()
