import json
import tempfile
import unittest
from pathlib import Path

from wireless.router_auditor import audit_router_config


class RouterAuditorTests(unittest.TestCase):

    def audit(self, data, suffix=".json"):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ("router" + suffix)

            if isinstance(data, dict):
                path.write_text(json.dumps(data), encoding="utf-8")
            else:
                path.write_text(data, encoding="utf-8")

            return audit_router_config(path)

    def test_open_wifi_detected(self):
        result = self.audit({"wireless": {"security": "open"}})
        self.assertEqual(result["status"], "ANALYZED")
        self.assertIn("OPEN_WIFI", [f["category"] for f in result["findings"]])

    def test_wep_detected(self):
        result = self.audit({"security": "WEP"})
        self.assertIn("WEP_SECURITY", [f["category"] for f in result["findings"]])

    def test_wps_detected(self):
        result = self.audit({"wps_enabled": True})
        self.assertIn("WPS_ENABLED", [f["category"] for f in result["findings"]])

    def test_upnp_detected(self):
        result = self.audit({"upnp_enabled": True})
        self.assertIn("UPNP_ENABLED", [f["category"] for f in result["findings"]])

    def test_remote_admin_detected(self):
        result = self.audit({"remote_admin_enabled": True})
        self.assertIn("REMOTE_ADMIN_ENABLED", [f["category"] for f in result["findings"]])

    def test_disabled_firewall_detected(self):
        result = self.audit({"firewall_enabled": False})
        self.assertIn("FIREWALL_DISABLED", [f["category"] for f in result["findings"]])

    def test_secrets_are_not_returned(self):
        secret = "PrivateRouterPassword928!"
        result = self.audit({
            "wifi_password": secret,
            "security": "WPA2-AES",
        })
        self.assertNotIn(secret, str(result))
        self.assertFalse(result["secrets_disclosed"])

    def test_text_configuration(self):
        result = self.audit("wps_enabled=1\nupnp_enabled=1", ".conf")
        categories = [f["category"] for f in result["findings"]]
        self.assertIn("WPS_ENABLED", categories)
        self.assertIn("UPNP_ENABLED", categories)

    def test_missing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            result = audit_router_config(Path(directory) / "missing.json")
        self.assertEqual(result["status"], "FILE_NOT_FOUND")

    def test_unsupported_format(self):
        result = self.audit({"security": "open"}, ".exe")
        self.assertEqual(result["status"], "UNSUPPORTED_FORMAT")

    def test_invalid_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "router.json"
            path.write_text("{invalid", encoding="utf-8")
            result = audit_router_config(path)
        self.assertEqual(result["status"], "INVALID_CONFIG")


if __name__ == "__main__":
    unittest.main()
