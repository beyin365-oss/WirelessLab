import platform
import shutil
import subprocess

from wireless.interface_detection import collect_interfaces
from wireless.driver_detection import collect_driver_information
from wireless.evidence_manager import create_evidence, validate_evidence
from wireless.kernel_compatibility import assess_kernel_compatibility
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
    if check_utility("iw") == "NOT_INSTALLED":
        return {
            "status": "NOT_VERIFIED",
            "source": "UNKNOWN",
            "reason": "The iw utility is not installed."
        }

    result = run_readonly_command(["iw", "list"])

    if result["status"] != "AVAILABLE":
        return {
            "status": "NOT_VERIFIED",
            "source": "UNKNOWN",
            "reason": "Wireless driver capabilities could not be queried."
        }

    output = result["output"].lower()

    if "monitor" in output:
        return {
            "status": "DRIVER_REPORTED",
            "source": "iw list",
            "reason": "The wireless driver reports monitor-mode support."
        }

    return {
        "status": "NOT_VERIFIED",
        "source": "iw list",
        "reason": "Monitor-mode support was not found in the driver report."
    }


def assess_packet_injection():
    compatibility = collect_compatibility()

    if compatibility["root_access"] != "AVAILABLE":
        reason = "Required low-level wireless access is unavailable."

    elif compatibility["network_access"] != "AVAILABLE":
        reason = "Network interface access is restricted."

    else:
        reason = (
            "Packet injection requires separate adapter and driver "
            "verification. Utility availability is not proof."
        )

    return {
        "status": "NOT_VERIFIED",
        "reason": reason
    }


def build_capability_evidence(
    driver_info,
    monitor_report,
    injection_report,
    kernel_report
):
    evidence = []

    for driver in driver_info.get("drivers", []):
        driver_evidence = driver.get("evidence")

        if validate_evidence(driver_evidence):
            evidence.append(driver_evidence)
        else:
            evidence.append(create_evidence(
                "driver_attachment",
                details="Valid driver attachment evidence is unavailable."
            ))

    evidence.append(create_evidence(
        "monitor_mode",
        status="NOT_VERIFIED",
        source=monitor_report.get("source", "UNKNOWN"),
        confidence="LOW",
        details=monitor_report.get("reason", "")
    ))

    evidence.append(create_evidence(
        "packet_injection",
        status="NOT_VERIFIED",
        source="UNKNOWN",
        confidence="LOW",
        details=injection_report.get("reason", "")
    ))

    kernel_evidence = kernel_report.get("evidence")

    if validate_evidence(kernel_evidence):
        evidence.append(kernel_evidence)
    else:
        evidence.append(create_evidence(
            "kernel_compatibility",
            details="Valid kernel evidence is unavailable."
        ))

    return evidence


def collect_capability_assessment():
    interfaces = collect_interfaces()
    driver_info = collect_driver_information()
    monitor_mode = assess_monitor_mode()
    packet_injection = assess_packet_injection()
    kernel_compatibility = assess_kernel_compatibility()

    evidence = build_capability_evidence(
        driver_info,
        monitor_mode,
        packet_injection,
        kernel_compatibility
    )

    return {
        "platform": platform.system(),
        "interfaces": interfaces,
        "driver_information": driver_info,
        "monitor_mode": monitor_mode,
        "packet_injection": packet_injection,
        "kernel_compatibility": kernel_compatibility,
        "evidence": evidence,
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
        print(f"Linked: {driver.get('driver_linked', False)}")

    print("\n[MONITOR MODE]")
    print(f"Status: {report['monitor_mode']['status']}")
    print(f"Reason: {report['monitor_mode']['reason']}")

    print("\n[PACKET INJECTION]")
    print(f"Status: {report['packet_injection']['status']}")
    print(f"Reason: {report['packet_injection']['reason']}")

    kernel = report["kernel_compatibility"]
    print("\n[KERNEL COMPATIBILITY]")
    print(f"Kernel: {kernel['kernel_release']}")
    print(f"Version: {kernel['parsed_version']}")
    print(f"Status: {kernel['status']}")

    print("\n[HARDWARE EVIDENCE]")
    for item in report.get("evidence", []):
        print(f"\nCapability: {item['capability']}")
        print(f"Status: {item['status']}")
        print(f"Source: {item['source']}")
        print(f"Confidence: {item['confidence']}")
        print(f"Details: {item['details']}")

    print("\n[UTILITIES]")
    for name, path in report["utilities"].items():
        print(f"{name}: {path}")

    print("\n=================================")
