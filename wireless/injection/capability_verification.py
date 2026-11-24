import platform
from datetime import date

from wireless.usb_descriptor_parser import extract_usb_ids
from wireless.capability_assessment import collect_capability_assessment
from wireless.chipset_identification import identify_chipset
from wireless.usb_descriptor_bridge import inspect_connected_usb_devices
from wireless.evidence_manager import create_evidence


def build_adapter_inventory(driver_info, usb_report):
    from wireless.adapter_inventory import build_adapter_inventory as build
    return build(driver_info, usb_report)


def build_adapter_evidence(adapter):
    if not isinstance(adapter, dict):
        return []

    evidence = []
    today = date.today().isoformat()

    chipset = adapter.get("chipset_identification", {})
    if not isinstance(chipset, dict):
        chipset = {}

    driver = adapter.get("driver_compatibility", {})
    if not isinstance(driver, dict):
        driver = {}

    monitor = adapter.get("monitor_mode", {})
    if not isinstance(monitor, dict):
        monitor = {}

    runtime_monitor = adapter.get(
        "monitor_mode_runtime_observation", {}
    )
    if not isinstance(runtime_monitor, dict):
        runtime_monitor = {}

    evidence.append(create_evidence(
        "chipset_identification",
        status="NOT_VERIFIED",
        source="Chipset database identification",
        details=(
            "Database identification is not independent "
            "physical hardware verification."
        ),
    ))

    evidence.append(create_evidence(
        "driver_compatibility",
        status="NOT_VERIFIED",
        source="Driver name assessment",
        details=driver.get(
            "reason",
            "Driver compatibility has not been verified at runtime."
        ),
    ))

    evidence.append(create_evidence(
        "monitor_mode_support",
        status="NOT_VERIFIED",
        source="Driver-reported capability assessment",
        details=monitor.get(
            "reason",
            "Advertised monitor-mode support is not runtime verification."
        ),
    ))

    expected_interface = adapter.get("interface")
    observed = (
        adapter.get("source") == "SYSTEM_INTERFACE"
        and isinstance(expected_interface, str)
        and bool(expected_interface.strip())
        and expected_interface.strip().lower() != "unknown"
        and runtime_monitor.get("runtime_status") == "VERIFIED"
        and runtime_monitor.get("interface") == expected_interface
        and runtime_monitor.get("observed_type") == "monitor"
        and runtime_monitor.get("evidence_source")
        == "iw dev interface info"
    )

    evidence.append(create_evidence(
        "current_monitor_mode_state",
        status="VERIFIED" if observed else "NOT_VERIFIED",
        source=(
            runtime_monitor.get("evidence_source", "UNKNOWN")
            if observed else "UNKNOWN"
        ),
        verified_on=today if observed else "UNKNOWN",
        confidence="HIGH" if observed else "LOW",
        details=runtime_monitor.get(
            "reason",
            "Current monitor-mode state has not been verified."
        ),
    ))

    evidence.append(create_evidence(
        "packet_injection",
        status="NOT_VERIFIED",
        source="UNKNOWN",
        details=(
            "No controlled hardware packet-injection test "
            "has been performed."
        ),
    ))

    return evidence


def collect_injection_capability_verification():
    report = collect_capability_assessment()
    usb_report = inspect_connected_usb_devices()

    interfaces = report.get("interfaces", {}).get(
        "wireless_interfaces", {}
    )

    driver_info = report.get("driver_information", {})
    drivers = driver_info.get("drivers", [])

    chipset_results = []

    for driver in drivers:
        if not isinstance(driver, dict):
            continue

        chipset = identify_chipset({
            "vendor_id": driver.get("vendor_id"),
            "product_id": driver.get("device_id"),
        })

        chipset_results.append({
            "source": "SYSTEM_INTERFACE",
            "interface": driver.get("interface", "UNKNOWN"),
            "identification": chipset,
        })

    for device in usb_report.get("results", []):
        if not isinstance(device, dict):
            continue

        if device.get("status") != "SUCCESS":
            continue

        identifiers = extract_usb_ids(
            device.get("output", "")
        )

        if not identifiers:
            continue

        chipset = identify_chipset(identifiers)

        chipset_results.append({
            "source": "USB_DESCRIPTOR",
            "interface": "USB_DEVICE",
            "identification": chipset,
        })

    inventory = build_adapter_inventory(
        driver_info, usb_report
    )

    adapter_evidence = []

    for adapter in inventory:
        monitor_assessment = adapter.get("monitor_mode_assessment", {})
        if not isinstance(monitor_assessment, dict):
            monitor_assessment = {}

        adapter_evidence.append({
            "source": adapter.get("source", "UNKNOWN"),
            "interface": adapter.get("interface"),
            "hardware_id": adapter.get("hardware_id", "UNKNOWN"),
            "monitor_mode_assessment": monitor_assessment,
            "evidence": build_adapter_evidence(adapter),
        })

    monitor = report.get("monitor_mode", {})
    injection = report.get("packet_injection", {})

    return {
        "status": "ASSESSED",
        "platform": platform.system(),
        "architecture": report.get("architecture", "UNKNOWN"),
        "kernel": platform.release(),
        "environment": report.get("environment", {}),
        "adapter_discovery": interfaces,
        "usb_discovery": usb_report,
        "chipset_identification": chipset_results,
        "adapter_inventory": inventory,
        "adapter_evidence": adapter_evidence,
        "driver_information": driver_info,
        "monitor_mode": monitor,
        "packet_injection": injection,
        "injection_ready": False,
        "readiness_status": "NOT_EVALUATED",
        "readiness_reason": (
            "Authorization and runtime verification must be "
            "evaluated by the readiness gate."
        ),
        "transmission_test": "NOT_TESTED",
    }


def display_injection_capability_verification(report):
    print("\n========== WIRELESSLAB ==========")
    print("UNIFIED INJECTION CAPABILITY ASSESSMENT")
    print("================================")
    print("Platform:", report.get("platform"))
    print("Architecture:", report.get("architecture", "UNKNOWN"))
    print("System Release:", report.get("kernel"))

    environment = report.get("environment", {})
    print("\\n[ENVIRONMENT PREFLIGHT]")
    print("Status:", environment.get("status", "NOT_TESTED"))

    for name, probe in environment.get("probes", {}).items():
        print(name + ":", probe.get("assessment", "NOT_TESTED"))

    print("\n[ADAPTER DISCOVERY]")
    print("Status:", report["adapter_discovery"].get("status"))

    print("\n[USB DISCOVERY]")
    print("Status:", report["usb_discovery"].get("status"))
    print("Devices:", len(report["usb_discovery"].get("devices", [])))

    print("\n[CHIPSET IDENTIFICATION]")
    for item in report["chipset_identification"]:
        identification = item["identification"]
        print("Source:", item["source"])
        print("Status:", identification.get("status"))
        print("Chipset:", identification.get("chipset", "UNKNOWN"))

    print("\n[ADAPTER EVIDENCE]")
    for adapter in report.get("adapter_evidence", []):
        print("Interface:", adapter.get("interface"))

        assessment = adapter.get("monitor_mode_assessment", {})
        print(
            "Monitor assessment:",
            assessment.get("status", "NOT_ASSESSED"),
        )
        print(
            "Monitor assessment reason:",
            assessment.get("reason", "Not provided"),
        )

        for item in adapter["evidence"]:
            print(
                item["capability"],
                ":", item["status"],
                "| Source:", item["source"],
            )

    print("\n[DRIVER INFORMATION]")
    print("Status:", report["driver_information"].get("status"))

    print("\n[MONITOR MODE]")
    print("Status:", report["monitor_mode"].get("status"))
    print("Reason:", report["monitor_mode"].get("reason", "Not provided"))

    print("\n[PACKET INJECTION]")
    print("Status:", report["packet_injection"].get("status"))
    print("Reason:", report["packet_injection"].get("reason", "Not provided"))

    print("\n[FINAL RESULT]")
    print("Readiness status:", report["readiness_status"])
    print("Transmission test:", report["transmission_test"])
    print("================================")
