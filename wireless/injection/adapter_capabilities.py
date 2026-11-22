import re

from wireless.capability_assessment import (
    check_utility,
    run_readonly_command
)


def assess_driver_compatibility(driver, chipset):
    if not isinstance(driver, str) or not driver:
        return {
            "status": "NOT_VERIFIED",
            "reason": "No loaded driver was identified."
        }

    if not isinstance(chipset, dict):
        return {
            "status": "NOT_VERIFIED",
            "reason": "No chipset database record is available."
        }

    known_drivers = chipset.get("drivers", [])

    normalized_drivers = [
        item.split()[0].lower()
        for item in known_drivers
        if isinstance(item, str) and item.strip()
    ]

    if driver.lower() in normalized_drivers:
        return {
            "status": "DATABASE_NAME_MATCH",
            "reason": "The loaded driver name matches a database entry.",
            "runtime_status": "NOT_TESTED"
        }

    return {
        "status": "NOT_VERIFIED",
        "reason": "No confirmed driver-name match was found.",
        "runtime_status": "NOT_TESTED"
    }


def parse_phy_number(output):
    if not isinstance(output, str):
        return None

    match = re.search(r"\bwiphy\s+(\d+)\b", output)

    if not match:
        match = re.search(r"\bphy#(\d+)\b", output)

    return match.group(1) if match else None


def parse_monitor_mode_support(output):
    if not isinstance(output, str):
        return False

    lines = output.splitlines()
    inside_section = False

    for line in lines:
        stripped = line.strip()

        if stripped == "Supported interface modes:":
            inside_section = True
            continue

        if inside_section:
            if stripped and not line.startswith((" ", "\t")):
                break

            if re.match(r"^\*\s+monitor\b", stripped):
                return True

    return False


def assess_monitor_mode(interface):
    if not isinstance(interface, str) or not interface:
        return {
            "status": "NOT_VERIFIED",
            "reason": "No wireless interface was identified."
        }

    if check_utility("iw") == "NOT_INSTALLED":
        return {
            "status": "NOT_VERIFIED",
            "reason": "The iw utility is not installed."
        }

    interface_info = run_readonly_command(
        ["iw", "dev", interface, "info"]
    )

    if interface_info["status"] != "AVAILABLE":
        return {
            "status": "NOT_VERIFIED",
            "reason": "The interface PHY could not be identified."
        }

    phy_number = parse_phy_number(interface_info["output"])

    if phy_number is None:
        return {
            "status": "NOT_VERIFIED",
            "reason": "No PHY identifier was found for this interface."
        }

    phy_info = run_readonly_command(
        ["iw", "phy", f"phy{phy_number}", "info"]
    )

    if phy_info["status"] != "AVAILABLE":
        return {
            "status": "NOT_VERIFIED",
            "reason": "The wireless PHY capabilities could not be queried."
        }

    if parse_monitor_mode_support(phy_info["output"]):
        return {
            "status": "DRIVER_REPORTED",
            "reason": "The interface PHY reports monitor-mode support.",
            "runtime_status": "NOT_TESTED",
            "phy": f"phy{phy_number}"
        }

    return {
        "status": "NOT_VERIFIED",
        "reason": "Monitor-mode support was not found in this PHY report.",
        "runtime_status": "NOT_TESTED",
        "phy": f"phy{phy_number}"
    }


def assess_packet_injection(driver, chipset):
    database_status = "NOT_VERIFIED"

    if isinstance(chipset, dict):
        injection = chipset.get("packet_injection", {})
        if isinstance(injection, dict):
            database_status = injection.get("status", "NOT_VERIFIED")

    return {
        "status": "NOT_VERIFIED",
        "database_status": database_status,
        "driver": driver if isinstance(driver, str) else "UNKNOWN",
        "runtime_status": "NOT_TESTED",
        "reason": (
            "Chipset identification and driver information cannot prove "
            "packet injection. A separate controlled hardware test is required."
        )
    }
