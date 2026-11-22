import json
import re
from datetime import date
from pathlib import Path


DATABASE_PATH = Path(__file__).with_name("chipset_database.json")

CAPABILITY_STATUSES = (
    "VERIFIED",
    "NOT_SUPPORTED",
    "NOT_VERIFIED"
)


def valid_date(value):
    if not isinstance(value, str):
        return False

    try:
        return date.fromisoformat(value) <= date.today()
    except ValueError:
        return False


def validate_capability(name, data, errors, hardware_id):
    if data is None:
        return {
            "status": "NOT_VERIFIED",
            "source": "UNKNOWN",
            "verified_on": "UNKNOWN"
        }

    if not isinstance(data, dict):
        errors.append(f"Invalid {name} data for {hardware_id}")
        return None

    status = data.get("status", "NOT_VERIFIED")

    if status not in CAPABILITY_STATUSES:
        errors.append(f"Invalid {name} status for {hardware_id}")
        return None

    source = data.get("source", "UNKNOWN")
    verified_on = data.get("verified_on", "UNKNOWN")

    if status in ("VERIFIED", "NOT_SUPPORTED"):
        if not isinstance(source, str) or not source.strip():
            errors.append(f"Missing {name} evidence source for {hardware_id}")

        if not valid_date(verified_on):
            errors.append(f"Invalid {name} verification date for {hardware_id}")

    return {
        "status": status,
        "source": source,
        "verified_on": verified_on
    }


def validate_hardware_database(data):
    if not isinstance(data, dict):
        return {
            "status": "INVALID_DATABASE",
            "database": {},
            "errors": ["Database must be a JSON object."]
        }

    validated = {}
    errors = []

    for hardware_id, record in data.items():
        if not isinstance(hardware_id, str) or not re.fullmatch(
            r"[0-9a-fA-F]{4}:[0-9a-fA-F]{4}", hardware_id
        ):
            errors.append(f"Invalid hardware ID: {hardware_id}")
            continue

        if not isinstance(record, dict):
            errors.append(f"Invalid record for {hardware_id}")
            continue

        manufacturer = record.get("manufacturer")
        chipset = record.get("chipset")
        source = record.get("source")
        verified_on = record.get("verified_on")
        confidence = record.get("confidence")

        if not isinstance(manufacturer, str) or not manufacturer.strip():
            errors.append(f"Missing manufacturer for {hardware_id}")
            continue

        if not isinstance(chipset, str) or not chipset.strip():
            errors.append(f"Missing chipset for {hardware_id}")
            continue

        if not isinstance(source, str) or not source.strip():
            errors.append(f"Missing source for {hardware_id}")
            continue

        if not valid_date(verified_on):
            errors.append(f"Invalid verification date for {hardware_id}")
            continue

        if confidence not in ("HIGH", "MEDIUM", "LOW"):
            errors.append(f"Invalid confidence for {hardware_id}")
            continue

        drivers = record.get("drivers", [])

        if not isinstance(drivers, list) or not all(
            isinstance(driver, str) and driver.strip()
            for driver in drivers
        ):
            errors.append(f"Invalid driver list for {hardware_id}")
            continue

        driver_support = validate_capability(
            "driver support",
            record.get("driver_support"),
            errors,
            hardware_id
        )

        monitor_mode = validate_capability(
            "monitor mode",
            record.get("monitor_mode"),
            errors,
            hardware_id
        )

        packet_injection = validate_capability(
            "packet injection",
            record.get("packet_injection"),
            errors,
            hardware_id
        )

        kernel_compatibility = record.get("kernel_compatibility", [])

        if not isinstance(kernel_compatibility, list) or not all(
            isinstance(version, str) and version.strip()
            for version in kernel_compatibility
        ):
            errors.append(f"Invalid kernel compatibility list for {hardware_id}")
            continue

        if any(
            item is None
            for item in (
                driver_support,
                monitor_mode,
                packet_injection
            )
        ):
            continue

        validated[hardware_id.lower()] = {
            "manufacturer": manufacturer.strip(),
            "chipset": chipset.strip(),
            "source": source.strip(),
            "verified_on": verified_on,
            "confidence": confidence,
            "drivers": drivers,
            "driver_support": driver_support,
            "monitor_mode": monitor_mode,
            "packet_injection": packet_injection,
            "kernel_compatibility": kernel_compatibility
        }

    if errors:
        return {
            "status": "INVALID_DATABASE",
            "database": {},
            "errors": errors
        }

    return {
        "status": "VALID",
        "database": validated,
        "errors": []
    }


def load_hardware_database():
    try:
        with DATABASE_PATH.open("r", encoding="utf-8") as file:
            data = json.load(file)

    except FileNotFoundError:
        return {
            "status": "NOT_FOUND",
            "database": {},
            "errors": ["Hardware database file not found."]
        }

    except json.JSONDecodeError:
        return {
            "status": "INVALID_JSON",
            "database": {},
            "errors": ["Hardware database contains invalid JSON."]
        }

    except OSError as error:
        return {
            "status": "READ_ERROR",
            "database": {},
            "errors": [str(error)]
        }

    return validate_hardware_database(data)
