from wireless.chipset_identification import identify_chipset
from wireless.usb_descriptor_parser import extract_usb_ids
from wireless.usb_interface_correlation import correlate_wireless_interface
from wireless.injection.adapter_capabilities import (
    assess_driver_compatibility,
    assess_monitor_mode,
    assess_packet_injection,
)
from wireless.injection.monitor_assessment import assess_monitor_mode_state
from wireless.injection.monitor_verification import (
    verify_monitor_mode_runtime,
)


def normalize_hardware_id(vendor_id, device_id):
    try:
        vendor = str(vendor_id).strip().lower().removeprefix("0x")
        product = str(device_id).strip().lower().removeprefix("0x")

        if len(vendor) != 4 or len(product) != 4:
            return "UNKNOWN"

        int(vendor, 16)
        int(product, 16)

        return f"{vendor}:{product}"

    except (TypeError, ValueError):
        return "UNKNOWN"


def build_adapter_inventory(driver_info, usb_report):
    inventory = []

    if not isinstance(driver_info, dict):
        driver_info = {}

    if not isinstance(usb_report, dict):
        usb_report = {}

    drivers = driver_info.get("drivers", [])

    if not isinstance(drivers, list):
        drivers = []

    # Discover system wireless interfaces.
    for driver in drivers:
        if not isinstance(driver, dict):
            continue

        interface = driver.get("interface", "UNKNOWN")
        vendor_id = driver.get("vendor_id", "UNKNOWN")
        device_id = driver.get("device_id", "UNKNOWN")

        chipset = identify_chipset({
            "vendor_id": vendor_id,
            "product_id": device_id,
        })

        correlation = correlate_wireless_interface(interface)
        loaded_driver = driver.get("driver", "UNKNOWN")

        monitor_capability = assess_monitor_mode(interface)
        monitor_observation = verify_monitor_mode_runtime(interface)

        monitor_assessment = assess_monitor_mode_state(
            interface,
            monitor_capability,
            monitor_observation,
        )

        inventory.append({
            "source": "SYSTEM_INTERFACE",
            "interface": interface,
            "hardware_id": normalize_hardware_id(
                vendor_id, device_id
            ),
            "vendor_id": vendor_id,
            "device_id": device_id,
            "device_type": "WIRELESS_INTERFACE",
            "identity_status": chipset.get(
                "status", "NOT_VERIFIED"
            ),
            "chipset_identification": chipset,
            "usb_correlation": correlation,
            "interface_linked": (
                correlation.get("status") == "MATCHED"
            ),
            "loaded_driver": loaded_driver,
            "driver_compatibility": assess_driver_compatibility(
                loaded_driver, chipset
            ),
            "monitor_mode": monitor_capability,
            "monitor_mode_runtime_observation": monitor_observation,
            "monitor_mode_assessment": monitor_assessment,
            "packet_injection": assess_packet_injection(
                loaded_driver, chipset
            ),
            "runtime_monitor_mode": "NOT_TESTED",
            "runtime_packet_injection": "NOT_TESTED",
        })

    # Process USB descriptor reports.
    results = usb_report.get("results", [])

    if not isinstance(results, list):
        results = []

    for device in results:
        if not isinstance(device, dict):
            continue

        if device.get("status") != "SUCCESS":
            continue

        identifiers = extract_usb_ids(
            device.get("output", "")
        )

        if not identifiers:
            continue

        vendor_id = identifiers.get("vendor_id", "UNKNOWN")
        product_id = identifiers.get("product_id", "UNKNOWN")

        chipset = identify_chipset(identifiers)

        hardware_id = normalize_hardware_id(
            vendor_id, product_id
        )

        # Descriptor IDs alone cannot prove physical interface identity.
        inventory.append({
            "source": "USB_DESCRIPTOR",
            "interface": None,
            "device": device.get("device", "USB_DEVICE"),
            "hardware_id": hardware_id,
            "vendor_id": vendor_id,
            "device_id": product_id,
            "device_type": (
                "POTENTIAL_WIRELESS_ADAPTER"
                if chipset.get("status") == "IDENTIFIED"
                else "UNKNOWN_DEVICE"
            ),
            "interface_linked": False,
            "identity_status": chipset.get(
                "status", "NOT_VERIFIED"
            ),
            "chipset_identification": chipset,
            "loaded_driver": "UNKNOWN",
            "driver_compatibility": {
                "status": "NOT_VERIFIED"
            },
            "monitor_mode": {
                "status": "NOT_VERIFIED",
                "reason": (
                    "USB runtime association is not established."
                ),
            },
            "packet_injection": {
                "status": "NOT_VERIFIED",
                "reason": (
                    "A separate controlled hardware test is required."
                ),
            },
            "runtime_monitor_mode": "NOT_TESTED",
            "runtime_packet_injection": "NOT_TESTED",
        })

    return inventory
