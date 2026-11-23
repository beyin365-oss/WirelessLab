from auditing.session_manager import load_audit_session
from auditing.authorization import validate_authorization
from wireless.injection.capability_verification import (
    collect_injection_capability_verification
)


def assess_injection_readiness(session_id):
    session_result = load_audit_session(session_id)

    if session_result.get("status") != "LOADED":
        return {
            "status": "SESSION_UNAVAILABLE",
            "reason": session_result.get("status")
        }

    session = session_result.get("session", {})

    authorization = validate_authorization(
        session,
        required_test="CONTROLLED_INJECTION_VERIFICATION",
    )

    if authorization.get("status") != "AUTHORIZED":
        return {
            "status": "AUTHORIZATION_REQUIRED",
            "reason": authorization.get("reason"),
            "authorization_status": authorization.get("status"),
        }

    target = session.get("target")
    scope = session.get("scope")

    if not isinstance(target, str) or not target.strip():
        return {"status": "INVALID_TARGET"}

    if not isinstance(scope, str) or not scope.strip():
        return {"status": "INVALID_SCOPE"}

    capabilities = collect_injection_capability_verification()
    inventory = capabilities.get("adapter_inventory", [])

    if not isinstance(inventory, list):
        inventory = []

    identified_adapters = []

    for adapter in inventory:
        if not isinstance(adapter, dict):
            continue

        interface = adapter.get("interface")
        hardware_id = adapter.get("hardware_id")

        if adapter.get("source") != "SYSTEM_INTERFACE":
            continue

        if adapter.get("device_type") != "WIRELESS_INTERFACE":
            continue

        if adapter.get("identity_status") != "IDENTIFIED":
            continue

        if not isinstance(interface, str) or not interface.strip():
            continue

        if interface.strip() == "UNKNOWN":
            continue

        if not isinstance(hardware_id, str) or not hardware_id.strip():
            continue

        if hardware_id.strip() == "UNKNOWN":
            continue

        identified_adapters.append(adapter)

    eligible_adapters = []

    for adapter in inventory:
        if not isinstance(adapter, dict):
            continue

        if adapter.get("source") != "SYSTEM_INTERFACE":
            continue

        if adapter.get("device_type") != "WIRELESS_INTERFACE":
            continue

        if adapter.get("identity_status") != "IDENTIFIED":
            continue

        interface = adapter.get("interface")
        hardware_id = adapter.get("hardware_id")

        if not isinstance(interface, str) or not interface.strip():
            continue

        if interface.strip() == "UNKNOWN":
            continue

        if not isinstance(hardware_id, str) or not hardware_id.strip():
            continue

        if hardware_id.strip() == "UNKNOWN":
            continue

        driver = adapter.get("driver_compatibility", {})
        monitor = adapter.get("monitor_mode", {})
        injection = adapter.get("packet_injection", {})
        observation = adapter.get("monitor_mode_runtime_observation", {})
        assessment = adapter.get("monitor_mode_assessment", {})

        if not all(isinstance(item, dict) for item in (
            driver, monitor, injection, observation, assessment
        )):
            continue

        if observation.get("source") != "SYSTEM_INTERFACE":
            continue

        if observation.get("runtime_status") != "VERIFIED":
            continue

        if observation.get("interface") != interface:
            continue

        if observation.get("observed_type") != "monitor":
            continue

        if observation.get("evidence_source") != "iw dev interface info":
            continue

        if assessment.get("status") != "CURRENTLY_ACTIVE":
            continue

        if assessment.get("runtime_status") != "VERIFIED":
            continue

        if assessment.get("interface") != interface:
            continue

        if driver.get("status") != "VERIFIED":
            continue

        if driver.get("runtime_status") != "VERIFIED":
            continue

        if monitor.get("status") != "VERIFIED":
            continue

        if monitor.get("runtime_status") != "VERIFIED":
            continue

        if injection.get("status") != "VERIFIED":
            continue

        if injection.get("runtime_status") != "VERIFIED":
            continue

        if adapter.get("runtime_monitor_mode") != "VERIFIED":
            continue

        if adapter.get("runtime_packet_injection") != "VERIFIED":
            continue

        eligible_adapters.append(adapter)

    injection_ready = len(eligible_adapters) == 1

    return {
        "status": "ASSESSED",
        "session_id": session["session_id"],
        "target": target.strip(),
        "scope": scope.strip(),
        "authorization_confirmed": True,
        "hardware_status": (
            "IDENTIFIED" if identified_adapters else "NOT_VERIFIED"
        ),
        "driver_status": (
            "VERIFIED" if injection_ready else "NOT_VERIFIED"
        ),
        "monitor_mode": (
            "VERIFIED" if injection_ready else "NOT_VERIFIED"
        ),
        "packet_injection": (
            "VERIFIED" if injection_ready else "NOT_VERIFIED"
        ),
        "injection_ready": injection_ready,
        "eligible_adapter_count": len(eligible_adapters),
        "eligible_adapters": eligible_adapters,
        "capability_report": capabilities,
        "transmission_test": "NOT_TESTED",
        "reason": (
            "Exactly one adapter passed all runtime checks."
            if injection_ready else
            "No single identified adapter has all required runtime-verified capabilities."
        )
    }
