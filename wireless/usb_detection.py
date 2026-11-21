import json
import subprocess
import shutil


def get_usb_property(property_name):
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


def detect_usb_devices():
    usb_command = shutil.which("termux-usb")

    if not usb_command:
        return {
            "status": "NOT_INSTALLED",
            "devices": []
        }

    try:
        result = subprocess.run(
            [usb_command, "-l"],
            capture_output=True,
            text=True,
            timeout=10
        )

        if result.returncode != 0:
            return {
                "status": "ERROR",
                "devices": [],
                "error": result.stderr.strip()
            }

        devices = json.loads(result.stdout)

        return {
            "status": "AVAILABLE",
            "devices": devices if isinstance(devices, list) else []
        }

    except json.JSONDecodeError:
        return {
            "status": "INVALID_RESPONSE",
            "devices": []
        }

    except subprocess.TimeoutExpired:
        return {
            "status": "TIMEOUT",
            "devices": []
        }

    except OSError as error:
        return {
            "status": "ERROR",
            "devices": [],
            "error": str(error)
        }


def collect_usb_information():
    return {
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

    print("\n[USB COMMAND]")
    print(report["usb_command"] or "NOT INSTALLED")

    print("\n[USB DEVICES]")
    print(f"Status: {report['usb_devices']['status']}")

    devices = report["usb_devices"]["devices"]

    if devices:
        for device in devices:
            print(f"- {device}")
    else:
        print("No accessible USB devices detected.")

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
