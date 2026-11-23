from pathlib import Path

from wireless.interface_detection import collect_interfaces
from wireless.evidence_manager import create_evidence


SYS_NET = Path("/sys/class/net")


def inspect_driver(interface_name):
    if not isinstance(interface_name, str) or not interface_name:
        return {
            "interface": interface_name,
            "status": "INVALID_INTERFACE",
            "driver": "UNKNOWN",
            "driver_linked": False,
            "vendor_id": "UNKNOWN",
            "device_id": "UNKNOWN",
            "evidence": create_evidence(
                "driver_attachment",
                details="Invalid interface name."
            )
        }

    device_path = SYS_NET / interface_name / "device"

    if not device_path.exists():
        return {
            "interface": interface_name,
            "status": "NOT_VERIFIED",
            "driver": "UNKNOWN",
            "driver_linked": False,
            "vendor_id": "UNKNOWN",
            "device_id": "UNKNOWN",
            "evidence": create_evidence(
                "driver_attachment",
                details="Interface hardware device path is unavailable."
            )
        }

    try:
        driver_path = device_path / "driver"

        driver = (
            driver_path.resolve().name
            if driver_path.exists()
            else "UNKNOWN"
        )

        vendor_file = device_path / "vendor"
        device_file = device_path / "device"

        vendor_id = (
            vendor_file.read_text().strip().lower()
            if vendor_file.exists()
            else "UNKNOWN"
        )

        device_id = (
            device_file.read_text().strip().lower()
            if device_file.exists()
            else "UNKNOWN"
        )

        linked = driver != "UNKNOWN"

        evidence = create_evidence(
            "driver_attachment",
            source="Linux sysfs driver inspection" if linked else "UNKNOWN",
            confidence="MEDIUM" if linked else "LOW",
            details=(
                f"Interface: {interface_name}; Driver: {driver}. "
                "Driver attachment does not establish compatibility."
            )
        )

        return {
            "interface": interface_name,
            "status": "AVAILABLE",
            "driver": driver,
            "driver_linked": linked,
            "vendor_id": vendor_id,
            "device_id": device_id,
            "evidence": evidence
        }

    except PermissionError:
        status = "RESTRICTED"

    except OSError:
        status = "UNAVAILABLE"

    return {
        "interface": interface_name,
        "status": status,
        "driver": "UNKNOWN",
        "driver_linked": False,
        "vendor_id": "UNKNOWN",
        "device_id": "UNKNOWN",
        "evidence": create_evidence(
            "driver_attachment",
            details=f"Driver inspection failed: {status}."
        )
    }


def collect_driver_information():
    interfaces = collect_interfaces()
    wireless = interfaces["wireless_interfaces"]

    android_evidence = interfaces.get(
        "android_wifi_evidence", {}
    )

    if wireless["status"] != "AVAILABLE":
        return {
            "status": wireless["status"],
            "drivers": [],
            "android_wifi_evidence": android_evidence
        }

    if not wireless["interfaces"]:
        return {
            "status": "NO_WIRELESS_INTERFACES",
            "drivers": [],
            "android_wifi_evidence": android_evidence
        }

    results = [
        inspect_driver(name)
        for name in wireless["interfaces"]
    ]

    return {
        "status": "AVAILABLE",
        "drivers": results,
        "android_wifi_evidence": android_evidence
    }


def display_driver_information():
    report = collect_driver_information()

    print("\n========== WIRELESSLAB ==========")
    print("       WIRELESS DRIVER DETECTION")
    print("================================")
    print(f"\nStatus: {report['status']}")

    for driver in report["drivers"]:
        print(f"\nInterface: {driver['interface']}")
        print(f"Driver: {driver['driver']}")
        print(f"Driver linked: {driver.get('driver_linked', False)}")
        print(f"Vendor ID: {driver['vendor_id']}")
        print(f"Device ID: {driver['device_id']}")
        print(f"Inspection: {driver['status']}")

        evidence = driver.get("evidence", {})
        print(f"Evidence status: {evidence.get('status', 'NOT_VERIFIED')}")
        print(f"Evidence source: {evidence.get('source', 'UNKNOWN')}")

    print("\n================================")
    return report
