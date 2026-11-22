import json
import platform
import shutil
import subprocess
from pathlib import Path


USB_SYSFS = Path("/sys/bus/usb/devices")


def get_usb_property(property_name):
    if platform.system() != "Android":
        return "NOT_APPLICABLE"

    try:
        result = subprocess.run(
            ["getprop", property_name],
            capture_output=True,
            text=True,
            timeout=5
        )

        if result.returncode == 0:
            return result.stdout.strip() or "UNKNOWN"

        return "UNAVAILABLE"

    except (OSError, subprocess.TimeoutExpired):
        return "UNAVAILABLE"


def detect_termux_usb():
    usb_command = shutil.which("termux-usb")

    if not usb_command:
        return {"status": "NOT_INSTALLED", "devices": []}

    try:
        result = subprocess.run(
            [usb_command, "-l"],
            capture_output=True,
            text=True,
            timeout=10
        )

        if result.returncode != 0:
            return {"status": "ERROR", "devices": []}

        devices = json.loads(result.stdout)

        if not isinstance(devices, list):
            return {"status": "INVALID_RESPONSE", "devices": []}

        return {"status": "AVAILABLE", "devices": devices}

    except json.JSONDecodeError:
        return {"status": "INVALID_RESPONSE", "devices": []}
    except subprocess.TimeoutExpired:
        return {"status": "TIMEOUT", "devices": []}
    except OSError:
        return {"status": "ERROR", "devices": []}


def detect_linux_usb():
    devices = []

    try:
        for entry in USB_SYSFS.iterdir():
            vendor_file = entry / "idVendor"
            product_file = entry / "idProduct"

            if not vendor_file.is_file() or not product_file.is_file():
                continue

            try:
                devices.append({
                    "device": entry.name,
                    "vendor_id": vendor_file.read_text().strip().lower(),
                    "product_id": product_file.read_text().strip().lower(),
                    "manufacturer": (
                        (entry / "manufacturer").read_text().strip()
                        if (entry / "manufacturer").is_file()
                        else "UNKNOWN"
                    ),
                    "product": (
                        (entry / "product").read_text().strip()
                        if (entry / "product").is_file()
                        else "UNKNOWN"
                    ),
                    "source": "LINUX_SYSFS"
                })

            except PermissionError:
                continue
            except OSError:
                continue

        return {"status": "AVAILABLE", "devices": devices}

    except PermissionError:
        return {"status": "RESTRICTED", "devices": []}
    except FileNotFoundError:
        return {"status": "UNAVAILABLE", "devices": []}
    except OSError:
        return {"status": "UNAVAILABLE", "devices": []}


def detect_usb_devices():
    system = platform.system()

    if system == "Android":
        return detect_termux_usb()

    if system == "Linux":
        return detect_linux_usb()

    return {"status": "NOT_SUPPORTED", "devices": []}


def collect_usb_information():
    return {
        "platform": platform.system(),
        "usb_command": shutil.which("termux-usb"),
        "usb_devices": detect_usb_devices(),
        "usb_state": get_usb_property("sys.usb.state"),
        "usb_configuration": get_usb_property("sys.usb.config")
    }


def display_usb_information():
    report = collect_usb_information()

    print("\n========== WIRELESSLAB ==========")
    print("         USB DETECTION")
    print("================================")
    print("\nPlatform:", report["platform"])
    print("\n[USB DEVICES]")
    print("Status:", report["usb_devices"]["status"])

    for device in report["usb_devices"]["devices"]:
        print("-", device)

    print("\n[ANDROID USB STATE]")
    print(report["usb_state"])

    print("\n[USB CONFIGURATION]")
    print(report["usb_configuration"])

    print("\n[ADAPTER COMPATIBILITY]")
    print("NOT VERIFIED")

    print("\n================================")
    print("USB detection completed.")
    print("================================")

    return report


if __name__ == "__main__":
    display_usb_information()
