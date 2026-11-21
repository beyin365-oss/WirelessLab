from auditing.audit_engine import record_audit_result


def save_injection_readiness(session_id, readiness):
    if not isinstance(readiness, dict):
        return {"status": "INVALID_READINESS_DATA"}

    if readiness.get("status") != "ASSESSED":
        return {"status": "READINESS_NOT_ASSESSED"}

    if readiness.get("session_id") != session_id:
        return {"status": "SESSION_MISMATCH"}

    if readiness.get("authorization_confirmed") is not True:
        return {"status": "AUTHORIZATION_REQUIRED"}

    finding = {
        "category": "INJECTION_READINESS",
        "observation": "Packet injection readiness assessment recorded.",
        "hardware_status": readiness.get("hardware_status", "UNKNOWN"),
        "driver_status": readiness.get("driver_status", "UNKNOWN"),
        "monitor_mode": readiness.get("monitor_mode", "UNKNOWN"),
        "packet_injection": readiness.get("packet_injection", "UNKNOWN"),
        "injection_ready": readiness.get("injection_ready", False),
        "test_execution_status": "NOT_TESTED",
        "packet_transmission_status": "NOT_TESTED"
    }

    return record_audit_result(
        session_id,
        "INJECTION_READINESS",
        [finding]
    )
