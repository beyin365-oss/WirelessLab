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
            "driver_support": {"status": "NOT_VERIFIED"},
            "monitor_mode": {"status": "NOT_VERIFIED"},
            "packet_injection": {"status": "NOT_VERIFIED"},
            "kernel_compatibility": []
        }

    hardware_id = f"{vendor_id}:{product_id}"
    database_report = load_hardware_database()

    if database_report["status"] != "VALID":
        return {
            "status": "DATABASE_UNAVAILABLE",
            "hardware_id": hardware_id,
            "chipset": "UNKNOWN",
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
            "driver_support": {
                "status": "NOT_VERIFIED"
            },
            "monitor_mode": {
                "status": "NOT_VERIFIED"
            },
            "packet_injection": {
                "status": "NOT_VERIFIED"
            },
            "kernel_compatibility": []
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
        "drivers": match["drivers"],
        "driver_support": match["driver_support"],
        "monitor_mode": match["monitor_mode"],
        "packet_injection": match["packet_injection"],
        "kernel_compatibility": match["kernel_compatibility"]
    }


def display_chipset_identification(report):
    print("\n========== WIRELESSLAB ==========")
    print("       CHIPSET IDENTIFICATION")
    print("================================")

    if not isinstance(report, dict):
        print("Invalid identification report.")
        return

    print("Status:", report.get("status", "UNKNOWN"))
    print("Hardware ID:", report.get("hardware_id", "UNKNOWN"))
    print("Manufacturer:", report.get("manufacturer", "UNKNOWN"))
    print("Chipset:", report.get("chipset", "UNKNOWN"))

    print("\n[DRIVER SUPPORT]")
    print("Drivers:", report.get("drivers", []))
    print("Status:", report.get("driver_support", {}).get("status", "NOT_VERIFIED"))

    print("\n[MONITOR MODE]")
    print("Status:", report.get("monitor_mode", {}).get("status", "NOT_VERIFIED"))

    print("\n[PACKET INJECTION]")
    print("Status:", report.get("packet_injection", {}).get("status", "NOT_VERIFIED"))

    print("\n[KERNEL COMPATIBILITY]")
    print("Versions:", report.get("kernel_compatibility", []))

    print("\n[DATABASE EVIDENCE]")
    print("Source:", report.get("source", "UNKNOWN"))
    print("Verified:", report.get("verified_on", "UNKNOWN"))
    print("Confidence:", report.get("confidence", "UNKNOWN"))
    print("================================")
