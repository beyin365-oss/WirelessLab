import platform
import shutil
import subprocess


def check_root():
    if not shutil.which("su"):
        return "UNAVAILABLE"

    try:
        result = subprocess.run(
            ["su", "-c", "id"],
            capture_output=True,
            text=True,
            timeout=3
        )

        if result.returncode == 0 and "uid=0" in result.stdout:
            return "AVAILABLE"

        return "RESTRICTED"

    except Exception:
        return "RESTRICTED"


def command_status(command):
    return "AVAILABLE" if shutil.which(command) else "NOT_INSTALLED"


def check_network_access():
    if not shutil.which("ip"):
        return "NOT_INSTALLED"

    try:
        result = subprocess.run(
            ["ip", "-brief", "link"],
            capture_output=True,
            text=True,
            timeout=3
        )

        return "AVAILABLE" if result.returncode == 0 else "RESTRICTED"

    except Exception:
        return "RESTRICTED"


def collect_compatibility():
    return {
        "platform": platform.system(),
        "architecture": platform.machine(),
        "root_access": check_root(),
        "network_access": check_network_access(),
        "utilities": {
            "ip": command_status("ip"),
            "iw": command_status("iw"),
            "airmon-ng": command_status("airmon-ng"),
            "aircrack-ng": command_status("aircrack-ng")
        },
        "wireless_capabilities": {
            "monitor_mode": "NOT_VERIFIED",
            "packet_injection": "NOT_VERIFIED",
            "chipset_compatibility": "NOT_VERIFIED"
        }
    }


def check_compatibility():
    results = collect_compatibility()

    print("\n========== WIRELESSLAB ==========")
    print("       COMPATIBILITY CHECK")
    print("================================")

    print(f"\nPlatform: {results['platform']}")
    print(f"Architecture: {results['architecture']}")
    print(f"Root: {results['root_access']}")
    print(f"Network access: {results['network_access']}")

    print("\n[UTILITIES]")

    for name, status in results["utilities"].items():
        print(f"{name}: {status}")

    print("\n[WIRELESS CAPABILITIES]")

    for name, status in results["wireless_capabilities"].items():
        print(f"{name}: {status}")

    print("\n================================")
    print("Compatibility check completed.")
    print("================================")

    return results


if __name__ == "__main__":
    check_compatibility()
