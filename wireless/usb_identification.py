def identify_usb_device(device):
    """
    Identify a USB device using its available descriptors.

    This function does not access hardware directly.
    It analyses information supplied by another module.
    """

    if not isinstance(device, dict):
        return {
            "status": "INVALID_DATA",
            "device_type": "UNKNOWN"
        }

    vendor_id = device.get("vendor_id")
    product_id = device.get("product_id")

    manufacturer = device.get("manufacturer")
    product = device.get("product")

    if not vendor_id or not product_id:
        identification_status = "INCOMPLETE"
    else:
        identification_status = "IDENTIFIERS_AVAILABLE"

    return {
        "status": identification_status,
        "vendor_id": vendor_id or "UNKNOWN",
        "product_id": product_id or "UNKNOWN",
        "manufacturer": manufacturer or "UNKNOWN",
        "product": product or "UNKNOWN",
        "device_type": "UNCLASSIFIED",
        "wireless_adapter": "NOT VERIFIED",
        "chipset": "NOT VERIFIED",
        "driver_support": "NOT VERIFIED"
    }


def display_identification(report):
    print("\n========== WIRELESSLAB ==========")
    print("       USB DEVICE IDENTIFICATION")
    print("================================")

    print(f"\nIdentification: {report['status']}")
    print(f"Vendor ID: {report['vendor_id']}")
    print(f"Product ID: {report['product_id']}")
    print(f"Manufacturer: {report['manufacturer']}")
    print(f"Product: {report['product']}")

    print("\n[DEVICE CLASSIFICATION]")
    print(f"Device type: {report['device_type']}")
    print(f"Wireless adapter: {report['wireless_adapter']}")

    print("\n[HARDWARE COMPATIBILITY]")
    print(f"Chipset: {report['chipset']}")
    print(f"Driver support: {report['driver_support']}")

    print("\n================================")
    print("Identification completed.")
    print("================================")

def identify_detected_devices(usb_report):
    if not isinstance(usb_report, dict):
        print("\nInvalid USB report. Identification cannot continue.")
        return []

    devices = usb_report.get("devices", [])

    print("\n========== WIRELESSLAB ==========")
    print("     USB IDENTIFICATION")
    print("================================")

    if usb_report.get("status") != "AVAILABLE":
        print("\nUSB device listing is unavailable.")
        print("Identification cannot continue.")
        return []

    if not devices:
        print("\nNo USB devices detected.")
        print("No identification data is available.")
        return []

    results = []

    for device in devices:
        identification = identify_usb_device(device)
        results.append(identification)
        display_identification(identification)

    return results
