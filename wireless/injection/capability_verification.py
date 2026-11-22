import platform
import re

from wireless.capability_assessment import collect_capability_assessment
from wireless.chipset_identification import identify_chipset
from wireless.usb_descriptor_bridge import inspect_connected_usb_devices


def extract_usb_ids(output):
    if not isinstance(output, str):
        return None

    vendor = re.search(
        r"Vendor ID:\s*(?:0x)?([0-9a-fA-F]{4})",
        output
    )
    product = re.search(
        r"Product ID:\s*(?:0x)?([0-9a-fA-F]{4})",
        output
    )

    if not vendor or not product:
        return None

    return {
        "vendor_id": vendor.group(1),
        "product_id": product.group(1)
    }


def collect_injection_capability_verification():
    report = collect_capability_assessment()
    usb_report = inspect_connected_usb_devices()

    interfaces = report.get("interfaces", {}).get(
        "wireless_interfaces", {}
    )

    driver_info = report.get("driver_information", {})
    drivers = driver_info.get("drivers", [])

    chipset_results = []

    for driver in drivers:
        chipset = identify_chipset({
            "vendor_id": driver.get("vendor_id"),
            "product_id": driver.get("device_id")
        })

        chipset_results.append({
            "source": "SYSTEM_INTERFACE",
            "interface": driver.get("interface", "UNKNOWN"),
            "identification": chipset
        })

    for device in usb_report.get("results", []):
        if device.get("status") != "SUCCESS":
            continue

        identifiers = extract_usb_ids(device.get("output", ""))

        if not identifiers:
            continue

        chipset = identify_chipset(identifiers)

        chipset_results.append({
            "source": "USB_DESCRIPTOR",
            "interface": "USB_DEVICE",
            "identification": chipset
        })

    monitor = report.get("monitor_mode", {})
    injection = report.get("packet_injection", {})

    prerequisites_verified = (
        bool(drivers)
        and all(d.get("status") == "AVAILABLE" for d in drivers)
        and monitor.get("status") == "VERIFIED"
        and injection.get("status") == "VERIFIED"
    )

    return {
        "status": "ASSESSED",
        "platform": platform.system(),
        "kernel": platform.release(),
        "adapter_discovery": interfaces,
        "usb_discovery": usb_report,
        "chipset_identification": chipset_results,
        "driver_information": driver_info,
        "monitor_mode": monitor,
        "packet_injection": injection,
        "injection_ready": prerequisites_verified,
        "transmission_test": "NOT_TESTED"
    }


def display_injection_capability_verification(report):
    print("\n========== WIRELESSLAB ==========")
    print("UNIFIED INJECTION CAPABILITY ASSESSMENT")
    print("================================")

    print("Platform:", report.get("platform"))
    print("System Release:", report.get("kernel"))

    print("\n[ADAPTER DISCOVERY]")
    print("Status:", report["adapter_discovery"].get("status"))

    print("\n[USB DISCOVERY]")
    print("Status:", report["usb_discovery"].get("status"))
    print("Devices:", len(report["usb_discovery"].get("devices", [])))

    print("\n[CHIPSET IDENTIFICATION]")
    for item in report["chipset_identification"]:
        identification = item["identification"]
        print("Source:", item["source"])
        print("Status:", identification.get("status"))
        print("Chipset:", identification.get("chipset", "UNKNOWN"))

    print("\n[DRIVER INFORMATION]")
    print("Status:", report["driver_information"].get("status"))

    print("\n[MONITOR MODE]")
    print("Status:", report["monitor_mode"].get("status"))
    print("Reason:", report["monitor_mode"].get("reason", "Not provided"))

    print("\n[PACKET INJECTION]")
    print("Status:", report["packet_injection"].get("status"))
    print("Reason:", report["packet_injection"].get("reason", "Not provided"))

    print("\n[FINAL RESULT]")
    print("Injection ready:", report["injection_ready"])
    print("Transmission test:", report["transmission_test"])
    print("================================")
