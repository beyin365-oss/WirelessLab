import platform
from wireless.usb_descriptor_parser import extract_usb_ids

from wireless.capability_assessment import collect_capability_assessment
from wireless.chipset_identification import identify_chipset
from wireless.usb_descriptor_bridge import inspect_connected_usb_devices
from wireless.injection.adapter_capabilities import (
    assess_driver_compatibility,
    assess_monitor_mode,
    assess_packet_injection
)


def build_adapter_inventory(driver_info, usb_report):
    inventory = []

    for driver in driver_info.get("drivers", []):
        vendor_id = driver.get("vendor_id", "UNKNOWN")
        device_id = driver.get("device_id", "UNKNOWN")

        chipset = identify_chipset({
            "vendor_id": vendor_id,
            "product_id": device_id
        })

        hardware_id = "UNKNOWN"
        try:
            vendor = str(vendor_id).strip().lower().removeprefix("0x")
            product = str(device_id).strip().lower().removeprefix("0x")
            if len(vendor) == 4 and len(product) == 4:
                int(vendor, 16)
                int(product, 16)
                hardware_id = f"{vendor}:{product}"
        except (TypeError, ValueError):
            pass

        loaded_driver = driver.get("driver", "UNKNOWN")
        database_drivers = chipset.get("drivers", [])

        driver_assessment = assess_driver_compatibility(
            loaded_driver, chipset
        )
        monitor_assessment = assess_monitor_mode(
            driver.get("interface", "")
        )
        injection_assessment = assess_packet_injection(
            loaded_driver, chipset
        )

        inventory.append({
            "source": "SYSTEM_INTERFACE",
            "interface": driver.get("interface", "UNKNOWN"),
            "hardware_id": hardware_id,
            "vendor_id": vendor_id,
            "device_id": device_id,
            "device_type": "WIRELESS_INTERFACE",
            "identity_status": chipset.get("status", "NOT_VERIFIED"),
            "chipset_identification": chipset,
            "loaded_driver": loaded_driver,
            "driver_compatibility": driver_assessment,
            "monitor_mode": monitor_assessment,
            "packet_injection": injection_assessment,
            "runtime_monitor_mode": "NOT_TESTED",
            "runtime_packet_injection": "NOT_TESTED"
        })

    for device in usb_report.get("results", []):
        if device.get("status") != "SUCCESS":
            continue

        identifiers = extract_usb_ids(device.get("output", ""))
        if not identifiers:
            continue

        chipset = identify_chipset(identifiers)
        vendor_id = identifiers.get("vendor_id", "UNKNOWN")
        product_id = identifiers.get("product_id", "UNKNOWN")

        inventory.append({
            "source": "USB_DESCRIPTOR",
            "interface": None,
            "device": device.get("device", "USB_DEVICE"),
            "hardware_id": f"{vendor_id}:{product_id}",
            "vendor_id": vendor_id,
            "device_id": product_id,
            "device_type": (
                "POTENTIAL_WIRELESS_ADAPTER"
                if chipset.get("status") == "IDENTIFIED"
                else "UNKNOWN_DEVICE"
            ),
            "interface_linked": False,
            "identity_status": chipset.get("status", "NOT_VERIFIED"),
            "chipset_identification": chipset,
            "loaded_driver": "UNKNOWN",
            "driver_compatibility": "NOT_VERIFIED",
            "monitor_mode": {"status": "NOT_VERIFIED", "reason": "USB device is not linked to a wireless interface."},
            "packet_injection": {"status": "NOT_VERIFIED", "reason": "USB device is not linked to a wireless interface."},
            "runtime_monitor_mode": "NOT_TESTED",
            "runtime_packet_injection": "NOT_TESTED"
        })

    return inventory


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
        "adapter_inventory": build_adapter_inventory(driver_info, usb_report),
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
