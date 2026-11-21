from pathlib import Path

from wireless.interface_detection import collect_interfaces


def inspect_driver(interface_name):
    device_path = Path("/sys/class/net") / interface_name / "device"

    if not device_path.exists():
        return {
            "interface": interface_name,
            "status": "NOT_VERIFIED",
            "driver": "UNKNOWN",
            "vendor_id": "UNKNOWN",
            "device_id": "UNKNOWN"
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
            vendor_file.read_text().strip()
            if vendor_file.exists()
            else "UNKNOWN"
        )

        device_id = (
            device_file.read_text().strip()
            if device_file.exists()
            else "UNKNOWN"
        )

        return {
            "interface": interface_name,
            "status": "AVAILABLE",
            "driver": driver,
            "vendor_id": vendor_id,
            "device_id": device_id
        }

    except PermissionError:
        return {
            "interface": interface_name,
            "status": "RESTRICTED",
            "driver": "UNKNOWN",
            "vendor_id": "UNKNOWN",
            "device_id": "UNKNOWN"
        }

    except OSError:
        return {
            "interface": interface_name,
            "status": "UNAVAILABLE",
            "driver": "UNKNOWN",
            "vendor_id": "UNKNOWN",
            "device_id": "UNKNOWN"
        }


def collect_driver_information():
    interfaces = collect_interfaces()
    wireless = interfaces["wireless_interfaces"]
    android_evidence = interfaces.get("android_wifi_evidence", {})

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
        print(f"Vendor ID: {driver['vendor_id']}")
        print(f"Device ID: {driver['device_id']}")
        print(f"Inspection: {driver['status']}")

    print("\n================================")

    return report
