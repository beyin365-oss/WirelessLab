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
    label = " ".join(str(part) for part in command)
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout
        )
        stderr = (result.stderr or "").strip().lower()
        denied = any(marker in stderr for marker in (
            "permission denied", "operation not permitted",
            "access denied", "cannot bind netlink socket",
            "failed to connect to generic netlink", "not permitted",
        ))
        return {
            "status": "AVAILABLE" if result.returncode == 0 else "RESTRICTED",
            "output": (result.stdout or "").strip(),
            "stderr": (result.stderr or "").strip(),
            "returncode": result.returncode,
            "command": label,
            "failure_class": (
                "OS_PERMISSION_RESTRICTED" if denied
                else "COMMAND_FAILED" if result.returncode else None
            ),
        }
    except subprocess.TimeoutExpired:
        return {
            "status": "TIMEOUT", "output": "", "stderr": "",
            "returncode": None, "command": label,
            "failure_class": "TIMEOUT",
        }
    except FileNotFoundError:
        return {
            "status": "UNAVAILABLE", "output": "", "stderr": "",
            "returncode": None, "command": label,
            "failure_class": "UTILITY_NOT_FOUND",
        }
    except PermissionError as exc:
        return {
            "status": "RESTRICTED", "output": "", "stderr": str(exc),
            "returncode": None, "command": label,
            "failure_class": "OS_PERMISSION_RESTRICTED",
        }
    except OSError as exc:
        denied = getattr(exc, "errno", None) in (1, 13)
        return {
            "status": "RESTRICTED" if denied else "UNAVAILABLE",
            "output": "", "stderr": str(exc), "returncode": None,
            "command": label,
            "failure_class": "OS_PERMISSION_RESTRICTED" if denied else "OS_ERROR",
        }

def assess_environment_preflight():
    commands = {
        "wireless_interfaces": ("iw", ["iw", "dev"]),
        "wireless_phy": ("iw", ["iw", "list"]),
        "network_interfaces": ("ip", ["ip", "-br", "link"]),
        "usb_devices": ("lsusb", ["lsusb"]),
    }
    probes = {}

    for name, (utility, command) in commands.items():
        utility_path = check_utility(utility)
        if utility_path == "NOT_INSTALLED":
            probes[name] = {
                "assessment": "UNAVAILABLE",
                "reason": f"{utility} is not installed.",
                "output": "", "stderr": "",
            }
            continue

        result = run_readonly_command(command)
        status = result["status"]
        failure = result.get("failure_class")

        if status == "RESTRICTED" and failure == "OS_PERMISSION_RESTRICTED":
            assessment = "ENVIRONMENT_RESTRICTED"
            reason = "Operating-system permissions blocked this diagnostic."
        elif status == "AVAILABLE":
            assessment = "AVAILABLE"
            reason = "Read-only diagnostic completed."
        elif status == "TIMEOUT":
            assessment = "NOT_TESTED"
            reason = "Diagnostic timed out."
        elif status == "UNAVAILABLE":
            assessment = "UNAVAILABLE"
            reason = "Utility or operating-system resource unavailable."
        else:
            assessment = "NOT_TESTED"
            reason = "Diagnostic failed without proving permission restriction."

        probes[name] = {
            "assessment": assessment,
            "reason": reason,
            "output": result.get("output", ""),
            "stderr": result.get("stderr", ""),
            "failure_class": failure,
        }

    values = [item["assessment"] for item in probes.values()]
    if "ENVIRONMENT_RESTRICTED" in values:
        overall = "ENVIRONMENT_RESTRICTED"
    elif all(probes[k]["assessment"] == "AVAILABLE" for k in (
        "wireless_interfaces", "wireless_phy", "network_interfaces"
    )):
        overall = "AVAILABLE"
    elif all(value == "UNAVAILABLE" for value in values):
        overall = "UNAVAILABLE"
    else:
        overall = "NOT_TESTED"

    return {
        "status": overall,
        "platform": platform.system(),
        "platform_release": platform.release(),
        "architecture": platform.machine(),
        "probes": probes,
        "hardware_compatibility": "NOT_VERIFIED",
        "monitor_mode_transition": "NOT_TESTED",
        "packet_injection": "NOT_TESTED",
    }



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
    environment = assess_environment_preflight()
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
        "architecture": platform.machine(),
        "interfaces": interfaces,
        "environment": environment,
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
    print("\\n========== WIRELESSLAB ==========")
    print("   WIRELESS CAPABILITY ASSESSMENT")
    print("=================================")
    print("Platform:", report.get("platform"))
    print("Architecture:", report.get("architecture", "UNKNOWN"))

    environment = report.get("environment", {})
    print("\\n[ENVIRONMENT PREFLIGHT]")
    print("Status:", environment.get("status", "NOT_TESTED"))
    print("Kernel:", environment.get("platform_release", "UNKNOWN"))

    for name, probe in environment.get("probes", {}).items():
        print(name + ":", probe.get("assessment", "NOT_TESTED"))
        print("Reason:", probe.get("reason", "Unavailable"))

    driver_info = report.get("driver_information", {})
    print("\\n[DRIVER INFORMATION]")
    print("Status:", driver_info.get("status", "UNKNOWN"))

    for driver in driver_info.get("drivers", []):
        print("Interface:", driver.get("interface", "UNKNOWN"))
        print("Driver:", driver.get("driver", "UNKNOWN"))
        print("Linked:", driver.get("driver_linked", False))

    print("\\n[MONITOR MODE]")
    print("Status:", report["monitor_mode"]["status"])
    print("Reason:", report["monitor_mode"]["reason"])

    print("\\n[PACKET INJECTION]")
    print("Status:", report["packet_injection"]["status"])
    print("Reason:", report["packet_injection"]["reason"])

    kernel = report["kernel_compatibility"]
    print("\\n[KERNEL COMPATIBILITY]")
    print("Kernel:", kernel["kernel_release"])
    print("Version:", kernel["parsed_version"])
    print("Status:", kernel["status"])

    print("\\n[HARDWARE EVIDENCE]")
    for item in report.get("evidence", []):
        print("\\nCapability:", item["capability"])
        print("Status:", item["status"])
        print("Source:", item["source"])
        print("Confidence:", item["confidence"])
        print("Details:", item["details"])

    print("\\n[UTILITIES]")
    for name, path in report["utilities"].items():
        print(name + ":", path)
