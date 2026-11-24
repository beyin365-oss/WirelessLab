import uuid
import json
from pathlib import Path
from datetime import datetime, timezone
from auditing.session_manager import load_audit_session
from auditing.authorization import validate_authorization
from wireless.capability_assessment import collect_capability_assessment


def evaluate_audit_readiness(session_id):
    session_result = load_audit_session(session_id)

    if session_result["status"] != "LOADED":
        return {
            "status": "SESSION_UNAVAILABLE",
            "reason": session_result["status"]
        }

    session = session_result["session"]

    if session.get("authorization_confirmed") is not True:
        return {"status": "AUTHORIZATION_REQUIRED"}

    capabilities = collect_capability_assessment()

    interfaces = capabilities.get("interfaces", {})
    monitor_mode = capabilities.get("monitor_mode", {}).get("status")
    packet_injection = capabilities.get("packet_injection", {}).get("status")

    active_ready = (
        interfaces.get("status") == "AVAILABLE"
        and monitor_mode == "VERIFIED"
        and packet_injection == "VERIFIED"
    )

    wireless = interfaces.get("wireless_interfaces", {})
    wireless_available = (
        wireless.get("status") == "AVAILABLE"
        and bool(wireless.get("interfaces"))
    )

    return {
        "status": "ASSESSED",
        "session_id": session["session_id"],
        "target": session["target"],
        "scope": session["scope"],
        "authorization_confirmed": True,
        "capabilities": capabilities,
        "passive_assessment": (
            "INTERFACE_ACCESS_AVAILABLE"
            if wireless_available
            else "NOT_VERIFIED"
        ),
        "active_testing": (
            "ELIGIBLE_FOR_FURTHER_REVIEW"
            if active_ready
            else "BLOCKED"
        )
    }


def record_audit_result(session_id, assessment_type, findings, metadata=None):
    session_result = load_audit_session(session_id)

    if session_result["status"] != "LOADED":
        return {"status": "SESSION_UNAVAILABLE"}

    session = session_result["session"]

    if not isinstance(assessment_type, str) or not assessment_type.strip():
        return {"status": "INVALID_ASSESSMENT_TYPE"}

    if not isinstance(findings, list):
        return {"status": "INVALID_FINDINGS"}

    if not all(isinstance(item, dict) for item in findings):
        return {"status": "INVALID_FINDING_ENTRY"}

    if metadata is not None and not isinstance(metadata, dict):
        return {"status": "INVALID_METADATA"}

    required_tests = {
        "PASSIVE_ASSESSMENT": "PASSIVE_DIAGNOSTICS",
        "INJECTION_READINESS": "CONTROLLED_INJECTION_VERIFICATION",
        "OFFLINE_CAPTURE_ANALYSIS": "OFFLINE_CAPTURE_ANALYSIS",
        "PASSWORD_SECURITY_AUDIT": "PASSWORD_SECURITY_AUDIT",
        "ROUTER_CONFIGURATION_AUDIT": "ROUTER_CONFIGURATION_AUDIT",
        "SAVED_CREDENTIAL_RECOVERY": "SAVED_CREDENTIAL_RECOVERY",
        "LIVE_PASSIVE_HANDSHAKE_MONITORING": "LIVE_PASSIVE_HANDSHAKE_MONITORING",
    }

    normalized_type = assessment_type.strip()
    if normalized_type not in required_tests:
        return {"status": "UNSUPPORTED_ASSESSMENT_TYPE"}

    required_test = required_tests[normalized_type]

    authorization = validate_authorization(
        session,
        required_test=required_test,
    )

    if authorization.get("status") != "AUTHORIZED":
        return {
            "status": "AUTHORIZATION_REQUIRED",
            "authorization_status": authorization.get("status"),
            "reason": authorization.get("reason"),
        }

    result_id = str(__import__("uuid").uuid4())

    result_data = {
        "result_id": result_id,
        "session_id": session_id,
        "assessment_type": normalized_type,
        "findings": findings,
        "finding_count": len(findings),
        "metadata": metadata if metadata is not None else {},
        "recorded_at": datetime.now(timezone.utc).isoformat()
    }

    project_directory = Path(__file__).resolve().parent.parent
    results_directory = project_directory / "auditing" / "results"
    results_directory.mkdir(parents=True, exist_ok=True)

    result_path = results_directory / f"{result_id}.json"

    with result_path.open("x", encoding="utf-8") as file:
        json.dump(result_data, file, indent=4, ensure_ascii=False)

    return {
        "status": "SAVED",
        "result_id": result_id,
        "path": str(result_path)
    }


def load_audit_result(result_id):
    if not isinstance(result_id, str) or not result_id.strip():
        return {"status": "INVALID_RESULT_ID"}

    try:
        result_id = str(uuid.UUID(result_id))
    except ValueError:
        return {"status": "INVALID_RESULT_ID"}

    project_directory = Path(__file__).resolve().parent.parent
    results_directory = project_directory / "auditing" / "results"
    result_path = results_directory / f"{result_id}.json"

    if not result_path.is_file():
        return {"status": "RESULT_NOT_FOUND"}

    try:
        with result_path.open("r", encoding="utf-8") as file:
            result = json.load(file)
    except (OSError, json.JSONDecodeError):
        return {"status": "RESULT_READ_ERROR"}

    if not isinstance(result, dict):
        return {"status": "INVALID_RESULT_DATA"}

    if result.get("result_id") != result_id:
        return {"status": "INVALID_RESULT_DATA"}

    return {
        "status": "LOADED",
        "result": result
    }
