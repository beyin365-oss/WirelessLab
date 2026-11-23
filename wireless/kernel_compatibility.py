import platform
import subprocess

from wireless.evidence_manager import create_evidence


def get_kernel_release():
    try:
        result = subprocess.run(
            ["uname", "-r"],
            capture_output=True,
            text=True,
            timeout=3
        )

        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()

    except (OSError, subprocess.TimeoutExpired):
        pass

    return "UNKNOWN"


def parse_kernel_version(value):
    if not isinstance(value, str):
        return None

    import re

    match = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?", value)

    if not match:
        return None

    return tuple(
        int(part) if part is not None else 0
        for part in match.groups()
    )


def assess_kernel_compatibility(documented_entries=None):
    system = platform.system()
    kernel_release = get_kernel_release()
    parsed_version = parse_kernel_version(kernel_release)

    if not isinstance(documented_entries, list):
        documented_entries = []

    evidence = create_evidence(
        "kernel_compatibility",
        source="uname -r" if kernel_release != "UNKNOWN" else "UNKNOWN",
        confidence="LOW",
        details=(
            f"Platform: {system}; "
            f"Kernel: {kernel_release}. "
            "Kernel identification does not prove adapter compatibility."
        )
    )

    return {
        "status": "NOT_VERIFIED",
        "platform": system,
        "android_version": (
            platform.release() if system == "Android" else None
        ),
        "kernel_release": kernel_release,
        "parsed_version": parsed_version,
        "documented_entries": documented_entries,
        "evidence": evidence
    }


def display_kernel_compatibility(report):
    print("\n========== WIRELESSLAB ==========")
    print("     KERNEL COMPATIBILITY")
    print("================================")

    print("Platform:", report["platform"])
    print("Android version:", report["android_version"])
    print("Kernel:", report["kernel_release"])
    print("Parsed version:", report["parsed_version"])
    print("Status:", report["status"])

    print("\n[DOCUMENTED COMPATIBILITY]")

    for entry in report["documented_entries"]:
        print("-", entry)

    evidence = report["evidence"]

    print("\n[EVIDENCE]")
    print("Status:", evidence["status"])
    print("Source:", evidence["source"])
    print("Confidence:", evidence["confidence"])
    print("Details:", evidence["details"])

    print("\n================================")
