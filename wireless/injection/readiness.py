from auditing.session_manager import load_audit_session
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

    session = session_result["session"]

    if session.get("authorization_confirmed") is not True:
        return {"status": "AUTHORIZATION_REQUIRED"}

    if not session.get("target", "").strip():
        return {"status": "INVALID_TARGET"}

    if not session.get("scope", "").strip():
        return {"status": "INVALID_SCOPE"}

    capabilities = collect_injection_capability_verification()

    interfaces = capabilities.get("adapter_discovery", {})
    drivers = capabilities.get("driver_information", {})
    monitor = capabilities.get("monitor_mode", {})
    injection = capabilities.get("packet_injection", {})

    return {
        "status": "ASSESSED",
        "session_id": session["session_id"],
        "target": session["target"],
        "scope": session["scope"],
        "authorization_confirmed": True,
        "hardware_status": interfaces.get("status", "UNKNOWN"),
        "driver_status": drivers.get("status", "UNKNOWN"),
        "monitor_mode": monitor.get("status", "UNKNOWN"),
        "packet_injection": injection.get("status", "UNKNOWN"),
        "injection_ready": capabilities.get("injection_ready", False),
        "capability_report": capabilities,
        "reason": (
            "All required capabilities must be verified before testing."
        )
    }
