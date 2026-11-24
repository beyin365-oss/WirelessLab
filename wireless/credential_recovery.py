import json
import re
from pathlib import Path
from configparser import ConfigParser

SUPPORTED_EXTENSIONS = {
    ".json", ".ini", ".conf", ".cfg", ".txt", ".nmconnection"
}

SECRET_KEYS = {
    "psk", "password", "passphrase", "wifi_password",
    "wireless_password", "wpa_psk", "pre_shared_key"
}

SSID_KEYS = {"ssid", "network_name", "wifi_name"}


def _normalize(value):
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


def _collect_json(data, records):
    if isinstance(data, dict):
        record = {}
        for key, value in data.items():
            normalized = _normalize(key)
            if normalized in SSID_KEYS | SECRET_KEYS:
                record[normalized] = value
        if record:
            records.append(record)
        for value in data.values():
            _collect_json(value, records)
    elif isinstance(data, list):
        for item in data:
            _collect_json(item, records)


def _parse_text(content):
    records = []
    current = {}

    for line in content.splitlines():
        line = line.strip()

        if not line or line.startswith(("#", ";", "[")):
            if current:
                records.append(current)
                current = {}
            continue

        match = re.match(
            r'^(ssid|network_name|wifi_name|psk|password|'
            r'passphrase|wifi_password|wpa_psk)\s*=\s*(.*?)\s*$',
            line,
            re.IGNORECASE,
        )
        if not match:
            continue

        key = _normalize(match.group(1))
        value = match.group(2).strip().strip('"').strip("'")
        current[key] = value

    if current:
        records.append(current)

    return records


def recover_from_export(file_path):
    path = Path(file_path)

    if not path.is_file():
        return {"status": "FILE_NOT_FOUND", "credentials": []}

    if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
        return {"status": "UNSUPPORTED_FORMAT", "credentials": []}

    try:
        content = path.read_text(encoding="utf-8")

        if not content.strip():
            return {"status": "EMPTY_FILE", "credentials": []}

        records = []

        if path.suffix.lower() == ".json":
            _collect_json(json.loads(content), records)
        elif path.suffix.lower() in (".ini", ".nmconnection"):
            parser = ConfigParser(interpolation=None)
            parser.read_string(content)

            # A NetworkManager profile can split its SSID and
            # password across [wifi] and [wifi-security].
            record = {}
            for section in parser.sections():
                for key, value in parser.items(section):
                    normalized = _normalize(key)
                    if normalized in SSID_KEYS | SECRET_KEYS:
                        record[normalized] = value

            if record:
                records.append(record)
        else:
            records = _parse_text(content)

        credentials = []

        for record in records:
            ssid = next(
                (record.get(key) for key in SSID_KEYS
                 if record.get(key)),
                None,
            )
            secret = next(
                (record.get(key) for key in SECRET_KEYS
                 if record.get(key)),
                None,
            )

            if not ssid:
                continue

            credentials.append({
                "ssid": str(ssid),
                "credential": str(secret) if secret else None,
                "credential_available": bool(secret),
                "source": "USER_PROVIDED_EXPORT",
            })

        return {
            "status": "RECOVERED" if credentials else "NO_CREDENTIALS_FOUND",
            "filename": path.name,
            "network_count": len(credentials),
            "credentials": credentials,
            "secrets_disclosed": False,
        }

    except (OSError, UnicodeError):
        return {"status": "READ_ERROR", "credentials": []}
    except (ValueError, json.JSONDecodeError):
        return {"status": "INVALID_FILE", "credentials": []}


def assess_credential_environment():
    import platform
    import shutil

    system = platform.system().lower()

    if system == "android":
        return {
            "status": "ENVIRONMENT_RESTRICTED",
            "platform": system,
            "reason": (
                "Android protected Wi-Fi credential storage "
                "is not accessible through this Termux workflow."
            ),
        }

    if shutil.which("nmcli"):
        return {
            "status": "SUPPORTED_TOOL_AVAILABLE",
            "platform": system,
            "tool": "nmcli",
            "reason": "NetworkManager utility is available.",
        }

    return {
        "status": "UNAVAILABLE",
        "platform": system,
        "reason": "No supported credential-store interface detected.",
    }
