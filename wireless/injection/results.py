from auditing.audit_engine import record_audit_result
from auditing.session_manager import load_audit_session
from wireless.injection.readiness import assess_injection_readiness
from auditing.authorization import validate_authorization


def save_injection_readiness(session_id, readiness):
    if not isinstance(readiness, dict):
        return {"status": "INVALID_READINESS_DATA"}

    if readiness.get("status") != "ASSESSED":
        return {"status": "READINESS_NOT_ASSESSED"}

    if readiness.get("session_id") != session_id:
        return {"status": "SESSION_MISMATCH"}

    session_result = load_audit_session(session_id)

    if session_result.get("status") != "LOADED":
        return {"status": "SESSION_UNAVAILABLE"}

    session = session_result["session"]

    if session.get("authorization_confirmed") is not True:
        return {"status": "AUTHORIZATION_REQUIRED"}

    if (
        readiness.get("target") != session.get("target")
        or readiness.get("scope") != session.get("scope")
    ):
        return {"status": "SESSION_SCOPE_MISMATCH"}

    authorization = validate_authorization(
        session,
        required_test="CONTROLLED_INJECTION_VERIFICATION",
    )

    if authorization.get("status") != "AUTHORIZED":
        return {
            "status": "AUTHORIZATION_REQUIRED",
            "reason": authorization.get("reason"),
        }

    if readiness.get("authorization_confirmed") is not True:
        return {"status": "AUTHORIZATION_REQUIRED"}

    fresh = assess_injection_readiness(session_id)

    if fresh.get("status") != "ASSESSED":
        return {"status": "READINESS_NOT_VERIFIED"}

    if (
        fresh.get("session_id") != session_id
        or fresh.get("target") != session.get("target")
        or fresh.get("scope") != session.get("scope")
        or fresh.get("authorization_confirmed") is not True
        or fresh.get("injection_ready") is not True
        or fresh.get("eligible_adapter_count") != 1
    ):
        return {"status": "READINESS_NOT_VERIFIED"}

    finding = {
        "category": "INJECTION_READINESS",
        "observation": "Fresh packet injection readiness assessment recorded.",
        "hardware_status": fresh.get("hardware_status", "UNKNOWN"),
        "driver_status": fresh.get("driver_status", "UNKNOWN"),
        "monitor_mode": fresh.get("monitor_mode", "UNKNOWN"),
        "packet_injection": fresh.get("packet_injection", "UNKNOWN"),
        "injection_ready": True,
        "eligible_adapter_count": 1,
        "preparation_status": "ELIGIBLE_FOR_MANUAL_REVIEW",
        "test_execution_status": "NOT_TESTED",
        "packet_transmission_status": "NOT_TESTED",
    }

    return record_audit_result(
        session_id,
        "INJECTION_READINESS",
        [finding],
    )
