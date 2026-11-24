import json
import uuid

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from auditing.session_manager import load_audit_session
from auditing.authorization import validate_authorization


PROJECT_DIRECTORY = Path(__file__).resolve().parent.parent
RESULTS_DIRECTORY = PROJECT_DIRECTORY / "auditing" / "results"
REPORTS_DIRECTORY = PROJECT_DIRECTORY / "auditing" / "reports"

SENSITIVE_KEY_PARTS = (
    "password",
    "passphrase",
    "plaintext_credential",
    "secret",
    "private_key",
    "key_data",
    "eapol_payload",
    "packet_payload",
    "nonce",
    "mic",
)


def _sanitize_evidence(value):
    """Remove sensitive values while preserving safe audit metadata."""
    if isinstance(value, dict):
        sanitized = {}

        for key, item in value.items():
            normalized = str(key).lower()

            if normalized.endswith("_stored") and isinstance(item, bool):
                sanitized[key] = item
                continue

            if any(part in normalized for part in SENSITIVE_KEY_PARTS):
                continue

            if normalized in ("raw_payload", "key_material"):
                continue

            sanitized[key] = _sanitize_evidence(item)

        return sanitized

    if isinstance(value, list):
        return [_sanitize_evidence(item) for item in value]

    if isinstance(value, tuple):
        return [_sanitize_evidence(item) for item in value]

    return value


def _load_result_file(path):
    try:
        with path.open("r", encoding="utf-8") as file:
            result = json.load(file)
    except (OSError, json.JSONDecodeError):
        return None

    if not isinstance(result, dict):
        return None

    try:
        expected_id = str(uuid.UUID(path.stem))
        actual_id = str(uuid.UUID(result.get("result_id", "")))
    except (ValueError, TypeError, AttributeError):
        return None

    if expected_id != actual_id:
        return None

    return result


def _finding_severity(finding):
    severity = finding.get("severity", "UNKNOWN")

    if not isinstance(severity, str):
        return "UNKNOWN"

    return severity.strip().upper() or "UNKNOWN"


def build_unified_audit_report(session_id):
    """Build a historical, session-specific JSON audit report."""
    session_response = load_audit_session(session_id)

    if session_response.get("status") != "LOADED":
        return {
            "status": "SESSION_UNAVAILABLE",
            "reason": session_response.get("status"),
        }

    session = session_response["session"]

    authorization = validate_authorization(session)

    results = []
    findings_by_severity = {}
    severity_counts = Counter()
    assessment_counts = Counter()
    handshake_evidence = []
    environment_evidence = []

    finding_count = 0
    unreadable_result_count = 0

    if RESULTS_DIRECTORY.exists():
        for result_file in sorted(RESULTS_DIRECTORY.glob("*.json")):
            result = _load_result_file(result_file)

            if result is None:
                unreadable_result_count += 1
                continue

            if result.get("session_id") != session_id:
                continue

            raw_findings = result.get("findings", [])

            if not isinstance(raw_findings, list):
                raw_findings = []

            safe_findings = []

            for finding in raw_findings:
                if not isinstance(finding, dict):
                    continue

                safe_finding = _sanitize_evidence(finding)
                safe_findings.append(safe_finding)

                severity = _finding_severity(finding)
                severity_counts[severity] += 1

                findings_by_severity.setdefault(
                    severity, []
                ).append({
                    "result_id": result.get("result_id"),
                    "assessment_type": result.get(
                        "assessment_type", "UNKNOWN"
                    ),
                    "finding": safe_finding,
                })

                finding_count += 1

                category = str(
                    finding.get("category", "")
                ).upper()

                if any(
                    marker in category
                    for marker in ("ENVIRONMENT", "CAPABILITY", "HARDWARE")
                ):
                    environment_evidence.append({
                        "result_id": result.get("result_id"),
                        "assessment_type": result.get(
                            "assessment_type", "UNKNOWN"
                        ),
                        "finding": safe_finding,
                    })

            assessment_type = result.get(
                "assessment_type", "UNKNOWN"
            )

            assessment_counts[assessment_type] += 1

            safe_result = {
                "result_id": result.get("result_id"),
                "session_id": session_id,
                "assessment_type": assessment_type,
                "recorded_at": result.get("recorded_at"),
                "finding_count": len(safe_findings),
                "metadata": _sanitize_evidence(
                    result.get("metadata", {})
                    if isinstance(result.get("metadata", {}), dict)
                    else {}
                ),
                "findings": safe_findings,
            }

            results.append(safe_result)

            if assessment_type in (
                "OFFLINE_CAPTURE_ANALYSIS",
                "LIVE_PASSIVE_HANDSHAKE_MONITORING",
            ):
                from auditing.dashboard import (
                    _extract_handshake_evidence,
                )

                evidence = _extract_handshake_evidence({
                    **result,
                    "findings": raw_findings,
                })

                if evidence:
                    handshake_evidence.append({
                        "result_id": result.get("result_id"),
                        "recorded_at": result.get("recorded_at"),
                        "evidence": evidence,
                    })

    results.sort(
        key=lambda item: item.get("recorded_at") or "",
        reverse=True,
    )

    for severity in findings_by_severity:
        findings_by_severity[severity].sort(
            key=lambda item: (
                item.get("finding", {}).get("category", "")
            )
        )

    authorization_record = session.get("authorization")

    if not isinstance(authorization_record, dict):
        authorization_record = None
    else:
        authorization_record = _sanitize_evidence(
            authorization_record
        )

    return {
        "status": "AVAILABLE",
        "report_type": "UNIFIED_WIRELESS_AUDIT_REPORT",
        "report_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),

        "session": {
            "session_id": session_id,
            "target": session.get("target"),
            "scope": session.get("scope"),
            "status": session.get("status"),
            "created_at": session.get("created_at"),
            "authorization_confirmed": (
                session.get("authorization_confirmed") is True
            ),
        },

        "authorization": {
            "current_status": authorization.get("status"),
            "reason": authorization.get("reason"),
            "stored_record": authorization_record,
            "history_available": False,
            "history_note": (
                "The session stores an authorization snapshot. "
                "No separate authorization change/event log exists."
            ),
        },

        "summary": {
            "assessment_count": len(results),
            "finding_count": finding_count,
            "assessments": dict(assessment_counts),
            "severity_counts": dict(severity_counts),
            "unreadable_result_files": unreadable_result_count,
        },

        "findings_by_severity": findings_by_severity,
        "assessment_results": results,
        "environment_evidence": environment_evidence,
        "handshake_evidence": handshake_evidence,

        "limitations": [
            "Authorization status reflects the current validation "
            "of the stored session, not proof of ownership.",
            "Historical results do not establish that authorization "
            "remains valid for new testing.",
            "Environment restrictions do not establish hardware "
            "incompatibility.",
            "Unverified capabilities must not be treated as verified.",
            "Live and offline handshake observations remain separate.",
            "Observing M1-M4 independently does not prove one "
            "complete correlated handshake.",
            "The session format does not maintain a separate "
            "authorization event history.",
        ],
    }


def export_unified_audit_report(session_id, output_path=None):
    """Export a unified report without modifying original evidence."""
    report = build_unified_audit_report(session_id)

    if report.get("status") != "AVAILABLE":
        return report

    if output_path is None:
        REPORTS_DIRECTORY.mkdir(parents=True, exist_ok=True)
        output_path = (
            REPORTS_DIRECTORY / f"{session_id}-unified-report.json"
        )
    else:
        output_path = Path(output_path)

    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)

        with output_path.open("x", encoding="utf-8") as file:
            json.dump(
                report,
                file,
                indent=4,
                ensure_ascii=False,
            )

    except FileExistsError:
        return {
            "status": "REPORT_ALREADY_EXISTS",
            "path": str(output_path),
        }

    except OSError as exc:
        return {
            "status": "EXPORT_ERROR",
            "reason": str(exc),
        }

    return {
        "status": "EXPORTED",
        "path": str(output_path),
        "session_id": session_id,
        "assessment_count": report["summary"]["assessment_count"],
        "finding_count": report["summary"]["finding_count"],
    }
