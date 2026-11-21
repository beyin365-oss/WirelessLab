import platform
import subprocess
from pathlib import Path


def detect_sys_interfaces():
    interface_directory = Path("/sys/class/net")

    try:
        interfaces = list(interface_directory.iterdir())
        return {
            "status": "AVAILABLE",
            "interfaces": [item.name for item in interfaces]
        }

    except PermissionError:
        return {
            "status": "RESTRICTED",
            "interfaces": []
        }

    except OSError:
        return {
            "status": "UNAVAILABLE",
            "interfaces": []
        }


def detect_wireless_interfaces():
    interface_directory = Path("/sys/class/net")
    wireless_interfaces = []

    try:
        for interface in interface_directory.iterdir():
            wireless_path = interface / "wireless"

            if wireless_path.exists():
                wireless_interfaces.append(interface.name)

        return {
            "status": "AVAILABLE",
            "interfaces": wireless_interfaces
        }

    except PermissionError:
        return {
            "status": "RESTRICTED",
            "interfaces": []
        }

    except OSError:
        return {
            "status": "UNAVAILABLE",
            "interfaces": []
        }


def detect_ip_interfaces():
    try:
        result = subprocess.run(
            ["ip", "-brief", "link"],
            capture_output=True,
            text=True,
            timeout=5
        )

        if result.returncode != 0:
            return {
                "status": "RESTRICTED",
                "output": []
            }

        return {
            "status": "AVAILABLE",
            "output": result.stdout.strip().splitlines()
        }

    except FileNotFoundError:
        return {
            "status": "NOT_INSTALLED",
            "output": []
        }

    except subprocess.TimeoutExpired:
        return {
            "status": "TIMEOUT",
            "output": []
        }

    except OSError:
        return {
            "status": "UNAVAILABLE",
            "output": []
        }



def detect_android_wifi_evidence():
    if platform.system() != "Android":
        return {"status": "NOT_APPLICABLE", "properties": {}}

    property_names = {
        "driver_version": "vendor.wlan.driver.version",
        "firmware_version": "vendor.wlan.firmware.version",
        "configured_ap_interface": "ro.vendor.wifi.sap.interface",
        "configured_concurrent_ap_interface": "ro.vendor.wifi.sap.concurrent.iface"
    }
    evidence = {}

    for name, property_name in property_names.items():
        try:
            result = subprocess.run(
                ["getprop", property_name],
                capture_output=True, text=True, timeout=3
            )
            evidence[name] = result.stdout.strip() if result.returncode == 0 else "UNAVAILABLE"
        except (OSError, subprocess.TimeoutExpired):
            evidence[name] = "UNAVAILABLE"

    status = "EVIDENCE_AVAILABLE" if any(
        value not in ("", "UNAVAILABLE") for value in evidence.values()
    ) else "NOT_AVAILABLE"
    return {"status": status, "properties": evidence}

def collect_interfaces():
    return {
        "platform": platform.system(),
        "android_wifi_evidence": detect_android_wifi_evidence(),
        "sys_interfaces": detect_sys_interfaces(),
        "wireless_interfaces": detect_wireless_interfaces(),
        "ip_interfaces": detect_ip_interfaces()
    }


def display_interfaces():
    report = collect_interfaces()

    print("\n========== WIRELESSLAB ==========")
    print("     NETWORK INTERFACE DETECTION")
    print("================================")

    print(f"\nPlatform: {report['platform']}")

    print("\n[NETWORK INTERFACES]")
    print(f"Status: {report['sys_interfaces']['status']}")

    for interface in report["sys_interfaces"]["interfaces"]:
        print(f"- {interface}")

    print("\n[WIRELESS INTERFACES]")
    print(f"Status: {report['wireless_interfaces']['status']}")

    for interface in report["wireless_interfaces"]["interfaces"]:
        print(f"- {interface}")

    print("\n[IP LINK INFORMATION]")
    print(f"Status: {report['ip_interfaces']['status']}")

    for interface in report["ip_interfaces"]["output"]:
        print(f"- {interface}")

    print("\n================================")
    print("Interface detection completed.")
    print("================================")

    return report


if __name__ == "__main__":
    display_interfaces()
