import platform
import sys
import socket
import subprocess


def get_android_property(name):
    try:
        result = subprocess.run(
            ["getprop", name],
            capture_output=True,
            text=True,
            timeout=3
        )
        return result.stdout.strip() or "Unknown"
    except Exception:
        return "Unavailable"


def collect_hardware():
    return {
        "operating_system": platform.system(),
        "os_version": platform.release(),
        "architecture": platform.machine(),
        "python_version": sys.version.split()[0],
        "manufacturer": get_android_property("ro.product.brand"),
        "model": get_android_property("ro.product.model"),
        "device": get_android_property("ro.product.device"),
        "cpu_abi": get_android_property("ro.product.cpu.abi"),
        "android_api": get_android_property("ro.build.version.sdk"),
        "hostname": socket.gethostname()
    }


def detect_hardware():
    hardware = collect_hardware()

    print("\n========== WIRELESSLAB ==========")
    print("       HARDWARE DETECTION")
    print("================================")

    print("\n[SYSTEM INFORMATION]")
    print(f"Operating System: {hardware['operating_system']}")
    print(f"OS Version: {hardware['os_version']}")
    print(f"Architecture: {hardware['architecture']}")
    print(f"Python Version: {hardware['python_version']}")

    print("\n[DEVICE INFORMATION]")
    print(f"Manufacturer: {hardware['manufacturer']}")
    print(f"Model: {hardware['model']}")
    print(f"Device: {hardware['device']}")
    print(f"CPU ABI: {hardware['cpu_abi']}")
    print(f"Android API: {hardware['android_api']}")
    print(f"Hostname: {hardware['hostname']}")

    print("\n================================")
    print("Hardware detection completed.")
    print("================================")

    return hardware


if __name__ == "__main__":
    detect_hardware()
