from wireless.hardware_database import load_hardware_database
from wireless.evidence_manager import create_evidence


def normalize_usb_id(value):
    if not isinstance(value, str):
        return None

    value = value.strip().lower()

    if value.startswith("0x"):
        value = value[2:]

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
            "chipset_evidence": create_evidence(
                "chipset_identification",
                details="USB hardware identifiers are incomplete."
            ),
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
            "chipset_evidence": create_evidence(
                "chipset_identification",
                details="Hardware database could not be validated."
            ),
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
            "chipset_evidence": create_evidence(
                "chipset_identification",
                details="No matching hardware record exists."
            ),
            "driver_support": {"status": "NOT_VERIFIED"},
            "monitor_mode": {"status": "NOT_VERIFIED"},
            "packet_injection": {"status": "NOT_VERIFIED"},
            "kernel_compatibility": []
        }

    chipset_evidence = create_evidence(
        "chipset_identification",
        status="VERIFIED",
        source=match["source"],
        verified_on=match["verified_on"],
        confidence=match["confidence"],
        details=f"Hardware ID {hardware_id} matches {match['chipset']}."
    )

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
        "chipset_evidence": chipset_evidence,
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

    print("\n[CHIPSET EVIDENCE]")
    evidence = report.get("chipset_evidence", {})
    print("Status:", evidence.get("status", "NOT_VERIFIED"))
    print("Source:", evidence.get("source", "UNKNOWN"))
    print("Confidence:", evidence.get("confidence", "LOW"))

    print("\n[DRIVER SUPPORT]")
    print("Drivers:", report.get("drivers", []))
    print("Status:", report.get("driver_support", {}).get("status", "NOT_VERIFIED"))

    print("\n[MONITOR MODE]")
    print("Status:", report.get("monitor_mode", {}).get("status", "NOT_VERIFIED"))

    print("\n[PACKET INJECTION]")
    print("Status:", report.get("packet_injection", {}).get("status", "NOT_VERIFIED"))

    print("\n[KERNEL COMPATIBILITY]")
    print("Versions:", report.get("kernel_compatibility", []))

    print("\n================================")
