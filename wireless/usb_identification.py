import re

from wireless.chipset_identification import identify_chipset
from wireless.usb_descriptor_bridge import inspect_connected_usb_devices
from wireless.usb_descriptor_parser import extract_usb_ids


def extract_usb_strings(output):
    if not isinstance(output, str):
        return {}

    manufacturer = re.search(r"Manufacturer:\s*(.+)", output)
    product = re.search(r"Product:\s*(.+)", output)

    return {
        "manufacturer": (
            manufacturer.group(1).strip()
            if manufacturer else "UNKNOWN"
        ),
        "product": (
            product.group(1).strip()
            if product else "UNKNOWN"
        )
    }


def identify_usb_device(device):
    if not isinstance(device, dict):
        return {
            "status": "INVALID_DATA",
            "device_type": "UNKNOWN"
        }

    identifiers = {
        "vendor_id": device.get("vendor_id"),
        "product_id": device.get("product_id")
    }

    chipset_report = identify_chipset(identifiers)

    return {
        "status": chipset_report.get("status", "UNKNOWN"),
        "vendor_id": identifiers["vendor_id"] or "UNKNOWN",
        "product_id": identifiers["product_id"] or "UNKNOWN",
        "manufacturer": device.get("manufacturer", "UNKNOWN"),
        "product": device.get("product", "UNKNOWN"),
        "device_type": (
            "POTENTIAL_WIRELESS_ADAPTER"
            if chipset_report.get("status") == "IDENTIFIED"
            else "UNKNOWN_DEVICE"
        ),
        "wireless_adapter": "NOT VERIFIED",
        "chipset": chipset_report.get("chipset", "UNKNOWN"),
        "driver_support": chipset_report.get(
            "driver_support", {"status": "NOT_VERIFIED"}
        ),
        "monitor_mode": chipset_report.get(
            "monitor_mode", {"status": "NOT_VERIFIED"}
        ),
        "packet_injection": chipset_report.get(
            "packet_injection", {"status": "NOT_VERIFIED"}
        ),
        "kernel_compatibility": chipset_report.get(
            "kernel_compatibility", []
        )
    }


def display_identification(report):
    print("\n========== WIRELESSLAB ==========")
    print("       USB DEVICE IDENTIFICATION")
    print("================================")

    print("\nIdentification:", report.get("status", "UNKNOWN"))
    print("Vendor ID:", report.get("vendor_id", "UNKNOWN"))
    print("Product ID:", report.get("product_id", "UNKNOWN"))
    print("Manufacturer:", report.get("manufacturer", "UNKNOWN"))
    print("Product:", report.get("product", "UNKNOWN"))

    print("\n[DEVICE CLASSIFICATION]")
    print("Device type:", report.get("device_type", "UNKNOWN"))
    print("Wireless adapter:", report.get("wireless_adapter", "NOT VERIFIED"))

    print("\n[HARDWARE COMPATIBILITY]")
    print("Chipset:", report.get("chipset", "UNKNOWN"))
    print("Driver support:", report.get("driver_support", {}))
    print("Monitor mode:", report.get("monitor_mode", {}))
    print("Packet injection:", report.get("packet_injection", {}))
    print("Kernel compatibility:", report.get("kernel_compatibility", []))

    print("\n================================")
    print("Identification completed.")
    print("================================")


def identify_linux_devices(devices):
    results = []

    for device in devices:
        identification = identify_usb_device(device)

        identification["source"] = "LINUX_SYSFS"
        identification["usb_device"] = device.get(
            "device", "UNKNOWN"
        )

        results.append(identification)
        display_identification(identification)

    return results


def identify_termux_devices(usb_report):
    descriptor_report = inspect_connected_usb_devices(usb_report)

    if descriptor_report.get("status") != "COMPLETED":
        print("\nUSB descriptor inspection unavailable.")
        print("Status:", descriptor_report.get("status"))
        return []

    results = []

    for item in descriptor_report.get("results", []):
        if item.get("status") != "SUCCESS":
            print("\nUnable to read USB device:", item.get("device"))
            print("Status:", item.get("status"))
            continue

        output = item.get("output", "")
        identifiers = extract_usb_ids(output)

        if not identifiers:
            print("\nUSB identifiers could not be extracted.")
            continue

        descriptors = extract_usb_strings(output)
        device = {**identifiers, **descriptors}

        identification = identify_usb_device(device)
        identification["source"] = "TERMUX_DESCRIPTOR"

        results.append(identification)
        display_identification(identification)

    return results


def identify_detected_devices(usb_report):
    if not isinstance(usb_report, dict):
        print("\nInvalid USB report. Identification cannot continue.")
        return []

    if usb_report.get("status") != "AVAILABLE":
        print("\nUSB device listing is unavailable.")
        return []

    devices = usb_report.get("devices", [])

    if not isinstance(devices, list) or not devices:
        print("\nNo USB devices detected.")
        return []

    linux_devices = [
        device for device in devices
        if isinstance(device, dict)
        and device.get("source") == "LINUX_SYSFS"
    ]

    other_devices = [
        device for device in devices
        if not (
            isinstance(device, dict)
            and device.get("source") == "LINUX_SYSFS"
        )
    ]

    results = []

    if linux_devices:
        results.extend(identify_linux_devices(linux_devices))

    if other_devices:
        termux_report = {
            **usb_report,
            "devices": other_devices
        }
        results.extend(identify_termux_devices(termux_report))

    return results
