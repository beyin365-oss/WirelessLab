import json
import tempfile
import unittest
from pathlib import Path

from wireless.credential_recovery import (
    recover_from_export,
    assess_credential_environment,
)


class CredentialRecoveryTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_json_export_recovers_credentials(self):
        path = self.directory / "wifi.json"
        path.write_text(json.dumps({
            "networks": [{
                "ssid": "MyNetwork",
                "psk": "example-secret",
            }]
        }))

        result = recover_from_export(path)

        self.assertEqual(result["status"], "RECOVERED")
        self.assertEqual(result["credentials"][0]["ssid"], "MyNetwork")
        self.assertEqual(
            result["credentials"][0]["credential"],
            "example-secret",
        )

    def test_ini_export_recovers_credentials(self):
        path = self.directory / "wifi.ini"
        path.write_text(
            "[wifi-security]\n"
            "ssid = HomeNetwork\n"
            "psk = example-secret\n"
        )

        result = recover_from_export(path)

        self.assertEqual(result["status"], "RECOVERED")
        self.assertEqual(result["credentials"][0]["ssid"], "HomeNetwork")


    def test_networkmanager_split_sections(self):
        path = self.directory / "home.nmconnection"
        path.write_text(
            "[connection]\n"
            "id=Home WiFi\n"
            "type=wifi\n"
            "[wifi]\n"
            "ssid=HomeNetwork\n"
            "[wifi-security]\n"
            "key-mgmt=wpa-psk\n"
            "psk=example-secret\n"
        )

        result = recover_from_export(path)

        self.assertEqual(result["status"], "RECOVERED")
        self.assertEqual(result["network_count"], 1)
        self.assertEqual(result["credentials"][0]["ssid"], "HomeNetwork")
        self.assertEqual(
            result["credentials"][0]["credential"],
            "example-secret",
        )

    def test_text_export_recovers_credentials(self):
        path = self.directory / "wifi.conf"
        path.write_text(
            'ssid="HomeNetwork"\n'
            'psk="example-secret"\n'
        )

        result = recover_from_export(path)

        self.assertEqual(result["status"], "RECOVERED")

    def test_missing_file(self):
        result = recover_from_export(self.directory / "missing.json")
        self.assertEqual(result["status"], "FILE_NOT_FOUND")

    def test_unsupported_format(self):
        path = self.directory / "wifi.xml"
        path.write_text("<wifi/>")
        result = recover_from_export(path)
        self.assertEqual(result["status"], "UNSUPPORTED_FORMAT")

    def test_empty_file(self):
        path = self.directory / "empty.json"
        path.write_text("")
        result = recover_from_export(path)
        self.assertEqual(result["status"], "EMPTY_FILE")

    def test_invalid_json(self):
        path = self.directory / "broken.json"
        path.write_text("{invalid")
        result = recover_from_export(path)
        self.assertEqual(result["status"], "INVALID_FILE")

    def test_network_without_password_is_reported(self):
        path = self.directory / "wifi.json"
        path.write_text(json.dumps({"ssid": "OpenNetwork"}))
        result = recover_from_export(path)

        self.assertEqual(result["status"], "RECOVERED")
        self.assertFalse(result["credentials"][0]["credential_available"])

    def test_secrets_are_not_marked_as_disclosed(self):
        path = self.directory / "wifi.json"
        path.write_text(json.dumps({
            "ssid": "Home",
            "password": "private-value",
        }))
        result = recover_from_export(path)

        self.assertFalse(result["secrets_disclosed"])

    def test_environment_report_is_structured(self):
        result = assess_credential_environment()
        self.assertIn(
            result["status"],
            ("ENVIRONMENT_RESTRICTED", "SUPPORTED_TOOL_AVAILABLE", "UNAVAILABLE"),
        )


if __name__ == "__main__":
    unittest.main()
