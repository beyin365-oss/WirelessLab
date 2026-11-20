from .hardware_detection import collect_hardware
from .compatibility import collect_compatibility


def run_diagnostics():
    hardware = collect_hardware()
    compatibility = collect_compatibility()

    return {
        "hardware": hardware,
        "compatibility": compatibility,
        "wireless_capabilities": compatibility["wireless_capabilities"]
    }


def display_diagnostics():
    report = run_diagnostics()

    print("\n========== WIRELESSLAB ==========")
    print("       CENTRAL DIAGNOSTICS")
    print("================================")

    print("\n[DEVICE]")
    print(f"Manufacturer: {report['hardware']['manufacturer']}")
    print(f"Model: {report['hardware']['model']}")
    print(f"Operating System: {report['hardware']['operating_system']}")
    print(f"Architecture: {report['hardware']['architecture']}")

    print("\n[ENVIRONMENT]")
    print(f"Root: {report['compatibility']['root_access']}")
    print(f"Network Access: {report['compatibility']['network_access']}")

    print("\n[UTILITIES]")
    for name, status in report["compatibility"]["utilities"].items():
        print(f"{name}: {status}")

    print("\n[WIRELESS CAPABILITIES]")
    for name, status in report["wireless_capabilities"].items():
        print(f"{name}: {status}")

    print("\n================================")
    print("Diagnostics completed.")
    print("================================")

    return report


if __name__ == "__main__":
    display_diagnostics()
