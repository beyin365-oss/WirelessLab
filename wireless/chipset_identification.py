from wireless.hardware_database import load_hardware_database


def normalize_usb_id(value):
    if not isinstance(value, str):
        return None

    value = value.strip().lower().replace("0x", "")

    if len(value) != 4:
        return None

    try:
        int(value, 16)
        return value
    except ValueError:
        return None


def identify_chipset(device):
    if not isinstance(device, dict):
        return {
            "status": "INVALID_DATA",
            "chipset": "UNKNOWN"
        }

    vendor_id = normalize_usb_id(device.get("vendor_id"))
    product_id = normalize_usb_id(device.get("product_id"))

    if not vendor_id or not product_id:
        return {
            "status": "INCOMPLETE_IDENTIFIERS",
            "vendor_id": vendor_id or "UNKNOWN",
            "product_id": product_id or "UNKNOWN",
            "chipset": "UNKNOWN",
            "driver_support": "NOT_VERIFIED"
        }

    hardware_id = f"{vendor_id}:{product_id}"

    database_report = load_hardware_database()

    if database_report["status"] != "VALID":
        return {
            "status": "DATABASE_UNAVAILABLE",
            "hardware_id": hardware_id,
            "chipset": "UNKNOWN",
            "driver_support": "NOT_VERIFIED",
            "errors": database_report["errors"]
        }

    match = database_report["database"].get(hardware_id)

    if match is None:
        return {
            "status": "NO_DATABASE_MATCH",
            "vendor_id": vendor_id,
            "product_id": product_id,
            "hardware_id": hardware_id,
            "chipset": "UNKNOWN",
            "driver_support": "NOT_VERIFIED"
        }

    return {
        "status": "IDENTIFIED",
        "vendor_id": vendor_id,
        "product_id": product_id,
        "hardware_id": hardware_id,
        "manufacturer": match["manufacturer"],
        "chipset": match["chipset"],
        "source": match["source"],
        "verified_on": match["verified_on"],
        "confidence": match["confidence"],
        "driver_support": "NOT_VERIFIED"
    }


def display_chipset_identification(report):
    print("\n========== WIRELESSLAB ==========")
    print("       CHIPSET IDENTIFICATION")
    print("================================")

    if not isinstance(report, dict):
        print("Invalid identification report.")
        return

    print(f"Status: {report.get('status', 'UNKNOWN')}")
    print(f"Hardware ID: {report.get('hardware_id', 'UNKNOWN')}")
    print(f"Manufacturer: {report.get('manufacturer', 'UNKNOWN')}")
    print(f"Chipset: {report.get('chipset', 'UNKNOWN')}")
    print(f"Evidence Source: {report.get('source', 'UNKNOWN')}")
    print(f"Verified On: {report.get('verified_on', 'UNKNOWN')}")
    print(f"Confidence: {report.get('confidence', 'UNKNOWN')}")
    print(f"Driver Support: {report.get('driver_support', 'NOT_VERIFIED')}")

    print("================================")
