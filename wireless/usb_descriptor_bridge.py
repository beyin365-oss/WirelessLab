import os
import shutil
import subprocess

from wireless.usb_detection import detect_usb_devices

USB_READER = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "usb_descriptor_reader"
)

TERMUX_USB = shutil.which("termux-usb")


def check_usb_availability():
    if not TERMUX_USB:
        return {
            "status": "NOT_INSTALLED",
            "devices": []
        }

    report = detect_usb_devices()

    if report["status"] != "AVAILABLE":
        return report

    if not report["devices"]:
        return {
            "status": "NO_DEVICES",
            "devices": []
        }

    return report


def read_usb_descriptor(device):
    if not os.path.isfile(USB_READER):
        return {
            "status": "READER_NOT_FOUND",
            "output": ""
        }

    if not os.access(USB_READER, os.X_OK):
        return {
            "status": "READER_NOT_EXECUTABLE",
            "output": ""
        }

    if not isinstance(device, str) or not device.strip():
        return {
            "status": "INVALID_DEVICE",
            "output": ""
        }

    try:
        result = subprocess.run(
            [
                TERMUX_USB,
                "-r",
                "-E",
                "-e",
                USB_READER,
                device
            ],
            capture_output=True,
            text=True,
            timeout=30
        )

        return {
            "status": "SUCCESS" if result.returncode == 0 else "ERROR",
            "output": result.stdout.strip(),
            "error": result.stderr.strip()
        }

    except subprocess.TimeoutExpired:
        return {
            "status": "TIMEOUT",
            "output": ""
        }

    except OSError as error:
        return {
            "status": "ERROR",
            "output": "",
            "error": str(error)
        }


def inspect_connected_usb_devices(usb_report=None):
    report = check_usb_availability() if usb_report is None else usb_report

    results = []

    if report["status"] != "AVAILABLE":
        return {
            "status": report["status"],
            "devices": [],
            "results": []
        }

    for device in report["devices"]:
        if not isinstance(device, str):
            continue

        result = read_usb_descriptor(device)

        results.append({
            "device": device,
            **result
        })

    return {
        "status": "COMPLETED",
        "devices": report["devices"],
        "results": results
    }


def display_usb_descriptor_results():
    report = inspect_connected_usb_devices()

    print("\n========== WIRELESSLAB ==========")
    print("      USB DESCRIPTOR INSPECTION")
    print("================================")

    print(f"\nStatus: {report['status']}")

    if report["status"] == "NO_DEVICES":
        print("No accessible USB devices found.")

    for item in report["results"]:
        print(f"\nDevice: {item['device']}")
        print(f"Reader status: {item['status']}")

        if item.get("output"):
            print(item["output"])

        if item.get("error"):
            print(f"Error: {item['error']}")

    print("\n================================")

    return report
