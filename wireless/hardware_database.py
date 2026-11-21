import json
import re
from datetime import date
from pathlib import Path


DATABASE_PATH = Path(__file__).with_name("chipset_database.json")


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

        if not isinstance(verified_on, str):
            errors.append(f"Missing verification date for {hardware_id}")
            continue

        try:
            verification_date = date.fromisoformat(verified_on)
        except ValueError:
            errors.append(f"Invalid verification date for {hardware_id}")
            continue

        if verification_date > date.today():
            errors.append(f"Future verification date for {hardware_id}")
            continue

        if confidence not in ("HIGH", "MEDIUM", "LOW"):
            errors.append(f"Invalid confidence for {hardware_id}")
            continue

        validated[hardware_id.lower()] = {
            "manufacturer": manufacturer.strip(),
            "chipset": chipset.strip(),
            "source": source.strip(),
            "verified_on": verified_on,
            "confidence": confidence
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
