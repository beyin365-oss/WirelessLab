import platform
import shutil
import subprocess

from wireless.interface_detection import collect_interfaces
from wireless.driver_detection import collect_driver_information
from core.compatibility import collect_compatibility


def check_utility(command):
    return shutil.which(command) or "NOT_INSTALLED"


def run_readonly_command(command, timeout=10):
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout
        )

        return {
            "status": "AVAILABLE" if result.returncode == 0 else "RESTRICTED",
            "output": result.stdout.strip()
        }

    except subprocess.TimeoutExpired:
        return {"status": "TIMEOUT", "output": ""}

    except OSError:
        return {"status": "UNAVAILABLE", "output": ""}


def assess_monitor_mode():
    iw_path = check_utility("iw")

    if iw_path == "NOT_INSTALLED":
        return {
            "status": "NOT_VERIFIED",
            "reason": "The iw utility is not installed."
        }

    result = run_readonly_command(["iw", "list"])

    if result["status"] != "AVAILABLE":
        return {
            "status": "NOT_VERIFIED",
            "reason": "Wireless driver capabilities could not be queried."
        }

    output = result["output"].lower()

    if "monitor" in output:
        return {
            "status": "DRIVER_REPORTED",
            "reason": "The wireless driver reports monitor-mode support."
        }

    return {
        "status": "NOT_VERIFIED",
        "reason": "Monitor-mode support was not found in the driver report."
    }


def assess_packet_injection():
    compatibility = collect_compatibility()

    if compatibility["root_access"] != "AVAILABLE":
        return {
            "status": "NOT_VERIFIED",
            "reason": "Required low-level wireless access is unavailable."
        }

    if compatibility["network_access"] != "AVAILABLE":
        return {
            "status": "NOT_VERIFIED",
            "reason": "Network interface access is restricted."
        }

    return {
        "status": "NOT_VERIFIED",
        "reason": (
            "Packet injection requires separate adapter and driver "
            "verification. Utility availability is not proof."
        )
    }


def collect_capability_assessment():
    return {
        "platform": platform.system(),
        "interfaces": collect_interfaces(),
        "driver_information": collect_driver_information(),
        "monitor_mode": assess_monitor_mode(),
        "packet_injection": assess_packet_injection(),
        "utilities": {
            "iw": check_utility("iw"),
            "airmon-ng": check_utility("airmon-ng"),
            "aircrack-ng": check_utility("aircrack-ng")
        }
    }


def display_capability_assessment(report):
    print("\n========== WIRELESSLAB ==========")
    print("   WIRELESS CAPABILITY ASSESSMENT")
    print("=================================")

    print(f"\nPlatform: {report['platform']}")
    driver_info = report.get("driver_information", {})
    print("\n[DRIVER INFORMATION]")
    print(f"Status: {driver_info.get('status', 'UNKNOWN')}")

    for driver in driver_info.get("drivers", []):
        print(f"Interface: {driver.get('interface', 'UNKNOWN')}")
        print(f"Driver: {driver.get('driver', 'UNKNOWN')}")

    android = report.get("interfaces", {}).get("android_wifi_evidence", {})
    print("\n[ANDROID WIFI EVIDENCE]")
    print(f"Status: {android.get('status', 'UNKNOWN')}")

    for name, value in android.get("properties", {}).items():
        print(f"{name.replace('_', ' ').title()}: {value}")

    print("\n[MONITOR MODE]")
    print(f"Status: {report['monitor_mode']['status']}")
    print(f"Reason: {report['monitor_mode']['reason']}")

    print("\n[PACKET INJECTION]")
    print(f"Status: {report['packet_injection']['status']}")
    print(f"Reason: {report['packet_injection']['reason']}")

    print("\n[UTILITIES]")
    for name, path in report["utilities"].items():
        print(f"{name}: {path}")

    print("\n=================================")
