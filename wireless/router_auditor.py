import json
import re
from pathlib import Path


SUPPORTED_FORMATS = {".json", ".txt", ".conf", ".cfg", ".ini"}


def _flatten(data, prefix=""):
    entries = []

    if isinstance(data, dict):
        for key, value in data.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            entries.extend(_flatten(value, name))

    elif isinstance(data, list):
        for index, value in enumerate(data):
            entries.extend(_flatten(value, f"{prefix}.{index}"))

    elif isinstance(data, (str, int, bool)):
        entries.append((prefix, str(data)))

    return entries


def _parse_text(content):
    entries = []

    pattern = re.compile(
        r"""^\s*(?:(?:option|set)\s+)?"""
        r"""([A-Za-z0-9_.@[\]-]+)\s*=?\s*"""
        r"""['"]?([^'"#;]+?)['"]?\s*(?:[#;].*)?$"""
    )

    for line in content.splitlines():
        match = pattern.match(line)
        if match:
            entries.append((match.group(1), match.group(2).strip()))

    return entries


def _enabled(value):
    return value.strip().lower() in {
        "1", "true", "yes", "on", "enabled"
    }


def _add(findings, category, severity, observation, recommendation):
    findings.append({
        "category": category,
        "severity": severity,
        "observation": observation,
        "recommendation": recommendation,
    })


def audit_router_config(file_path):
    path = Path(file_path)

    if not path.is_file():
        return {"status": "FILE_NOT_FOUND"}

    if path.suffix.lower() not in SUPPORTED_FORMATS:
        return {"status": "UNSUPPORTED_FORMAT"}

    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return {"status": "READ_ERROR"}

    if not content.strip():
        return {"status": "EMPTY_CONFIG"}

    try:
        if path.suffix.lower() == ".json":
            entries = _flatten(json.loads(content))
        else:
            entries = _parse_text(content)
    except (json.JSONDecodeError, ValueError):
        return {"status": "INVALID_CONFIG"}

    if not entries:
        return {"status": "NO_RECOGNIZED_SETTINGS"}

    findings = []
    inspected = set()

    for key, value in entries:
        normalized_key = re.sub(r"[^a-z0-9]", "", key.lower())
        normalized_value = value.strip().lower()

        if any(word in normalized_key for word in (
            "encryption", "security", "authmode", "wpa"
        )):
            inspected.add("wireless_security")

            if normalized_value in ("open", "none", "disabled"):
                _add(
                    findings, "OPEN_WIFI", "HIGH",
                    "A wireless security setting appears to allow open access.",
                    "Enable WPA2-AES or WPA3 security."
                )
            elif "wep" in normalized_value:
                _add(
                    findings, "WEP_SECURITY", "HIGH",
                    "A legacy WEP security setting was detected.",
                    "Replace WEP with WPA2-AES or WPA3."
                )
            elif "wpa1" in normalized_value or "tkip" in normalized_value:
                _add(
                    findings, "LEGACY_WIFI_SECURITY", "HIGH",
                    "Legacy wireless encryption was detected.",
                    "Use WPA2-AES or WPA3 where supported."
                )

        if "wps" in normalized_key:
            inspected.add("wps")
            if _enabled(normalized_value):
                _add(
                    findings, "WPS_ENABLED", "MEDIUM",
                    "WPS appears to be enabled.",
                    "Disable WPS if it is not required."
                )

        if "upnp" in normalized_key:
            inspected.add("upnp")
            if _enabled(normalized_value):
                _add(
                    findings, "UPNP_ENABLED", "MEDIUM",
                    "UPnP appears to be enabled.",
                    "Disable UPnP if it is not needed."
                )

        if ("remote" in normalized_key or "wan" in normalized_key) and (
            "admin" in normalized_key or "management" in normalized_key
        ):
            inspected.add("remote_management")
            if _enabled(normalized_value):
                _add(
                    findings, "REMOTE_ADMIN_ENABLED", "HIGH",
                    "Remote router administration appears enabled.",
                    "Restrict administration to trusted local access."
                )

        if "firewall" in normalized_key:
            inspected.add("firewall")
            if normalized_value in ("0", "false", "off", "disabled", "no"):
                _add(
                    findings, "FIREWALL_DISABLED", "HIGH",
                    "The configuration indicates that the firewall is disabled.",
                    "Enable the router firewall."
                )

    unique = {}
    for finding in findings:
        unique[finding["category"]] = finding

    return {
        "status": "ANALYZED",
        "filename": path.name,
        "settings_inspected": sorted(inspected),
        "findings": list(unique.values()),
        "finding_count": len(unique),
        "secrets_disclosed": False,
    }
