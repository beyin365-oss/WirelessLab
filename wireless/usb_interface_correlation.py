from pathlib import Path

SYS_NET = Path("/sys/class/net")
USB_SYSFS = Path("/sys/bus/usb/devices")


def find_usb_parent(device_path):
    try:
        current = Path(device_path).resolve()

        while current != current.parent:
            vendor_file = current / "idVendor"
            product_file = current / "idProduct"

            if vendor_file.is_file() and product_file.is_file():
                return {
                    "usb_device": current.name,
                    "usb_path": str(current),
                    "vendor_id": vendor_file.read_text().strip().lower(),
                    "product_id": product_file.read_text().strip().lower(),
                    "status": "MATCHED"
                }

            current = current.parent

    except (OSError, RuntimeError):
        pass

    return {
        "status": "NOT_VERIFIED",
        "usb_device": "UNKNOWN",
        "usb_path": "UNKNOWN",
        "vendor_id": "UNKNOWN",
        "product_id": "UNKNOWN"
    }


def correlate_wireless_interface(interface_name):
    if not isinstance(interface_name, str) or not interface_name:
        return {
            "interface": interface_name,
            "status": "INVALID_INTERFACE"
        }

    device_path = SYS_NET / interface_name / "device"

    try:
        if not device_path.exists():
            return {
                "interface": interface_name,
                "status": "NOT_VERIFIED"
            }

        result = find_usb_parent(device_path)

        return {
            "interface": interface_name,
            **result
        }

    except (OSError, RuntimeError):
        return {
            "interface": interface_name,
            "status": "NOT_VERIFIED",
            "usb_device": "UNKNOWN",
            "usb_path": "UNKNOWN",
            "vendor_id": "UNKNOWN",
            "product_id": "UNKNOWN"
        }


def correlate_all_wireless_interfaces(interface_names):
    if not isinstance(interface_names, (list, tuple)):
        return []

    return [
        correlate_wireless_interface(name)
        for name in interface_names
    ]
