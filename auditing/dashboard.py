from collections import Counter
from pathlib import Path

from auditing.session_manager import list_audit_sessions
from auditing.authorization import validate_authorization
from auditing.audit_engine import load_audit_result


PROJECT_DIRECTORY = Path(__file__).resolve().parent.parent
RESULTS_DIRECTORY = PROJECT_DIRECTORY / "auditing" / "results"


def get_audit_dashboard_data():
    session_response = list_audit_sessions()

    if session_response.get("status") != "AVAILABLE":
        return {
            "status": "SESSION_DATA_UNAVAILABLE",
            "sessions": [],
        }

    sessions = session_response.get("sessions", [])
    session_map = {
        session.get("session_id"): session
        for session in sessions
        if isinstance(session, dict) and session.get("session_id")
    }

    dashboard_sessions = {}

    for session_id, session in session_map.items():
        authorization = validate_authorization(session)

        dashboard_sessions[session_id] = {
            "session_id": session_id,
            "target": session.get("target", "UNKNOWN"),
            "scope": session.get("scope", ""),
            "created_at": session.get("created_at", ""),
            "session_status": session.get("status", "UNKNOWN"),
            "authorization_status": authorization.get("status", "UNKNOWN"),
            "authorization_reason": authorization.get("reason"),
            "assessment_count": 0,
            "finding_count": 0,
            "severity_counts": Counter(),
            "assessment_types": [],
            "results": [],
            "last_activity": session.get("created_at", ""),
        }

    recent_activity = []
    total_findings = 0
    severity_totals = Counter()
    assessment_totals = Counter()
    valid_result_count = 0
    unreadable_result_count = 0
    orphaned_result_count = 0

    if RESULTS_DIRECTORY.exists():
        for result_file in RESULTS_DIRECTORY.glob("*.json"):
            response = load_audit_result(result_file.stem)

            if response.get("status") != "LOADED":
                unreadable_result_count += 1
                continue

            result = response["result"]
            session_id = result.get("session_id")

            if session_id not in dashboard_sessions:
                orphaned_result_count += 1
                continue

            valid_result_count += 1

            result_summary = {
                "result_id": result.get("result_id"),
                "assessment_type": result.get("assessment_type", "UNKNOWN"),
                "finding_count": result.get("finding_count", 0),
                "recorded_at": result.get("recorded_at", ""),
            }

            session_data = dashboard_sessions[session_id]
            session_data["results"].append(result_summary)
            session_data["assessment_count"] += 1

            assessment_type = result_summary["assessment_type"]
            assessment_totals[assessment_type] += 1

            if assessment_type not in session_data["assessment_types"]:
                session_data["assessment_types"].append(assessment_type)

            findings = result.get("findings", [])

            if not isinstance(findings, list):
                findings = []

            result_severities = Counter()

            for finding in findings:
                if not isinstance(finding, dict):
                    continue

                severity = finding.get("severity", "UNKNOWN")

                if not isinstance(severity, str):
                    severity = "UNKNOWN"

                severity = severity.strip().upper() or "UNKNOWN"

                result_severities[severity] += 1
                severity_totals[severity] += 1
                session_data["severity_counts"][severity] += 1
                total_findings += 1

            session_data["finding_count"] += sum(result_severities.values())

            recorded_at = result_summary["recorded_at"]

            if recorded_at > session_data["last_activity"]:
                session_data["last_activity"] = recorded_at

            recent_activity.append({
                **result_summary,
                "session_id": session_id,
                "target": session_data["target"],
            })

    for session_data in dashboard_sessions.values():
        session_data["severity_counts"] = dict(
            session_data["severity_counts"]
        )

        session_data["results"].sort(
            key=lambda item: item["recorded_at"],
            reverse=True,
        )

        session_data["assessment_types"].sort()

    sorted_sessions = sorted(
        dashboard_sessions.values(),
        key=lambda item: item["last_activity"],
        reverse=True,
    )

    recent_activity.sort(
        key=lambda item: item["recorded_at"],
        reverse=True,
    )

    authorization_totals = Counter(
        session["authorization_status"]
        for session in sorted_sessions
    )

    return {
        "status": "AVAILABLE",
        "totals": {
            "sessions": len(sorted_sessions),
            "authorized_sessions": authorization_totals["AUTHORIZED"],
            "expired_sessions": authorization_totals["EXPIRED"],
            "blocked_sessions": authorization_totals["BLOCKED"],
            "invalid_sessions": authorization_totals["INVALID"],
            "results": valid_result_count,
            "findings": total_findings,
            "assessments": dict(assessment_totals),
            "severity": dict(severity_totals),
            "unreadable_results": unreadable_result_count,
            "orphaned_results": orphaned_result_count,
        },
        "sessions": sorted_sessions,
        "recent_activity": recent_activity[:10],
    }


def display_audit_dashboard():
    dashboard = get_audit_dashboard_data()

    print("\n========== UNIFIED AUDIT DASHBOARD ==========")

    if dashboard.get("status") != "AVAILABLE":
        print("Dashboard unavailable:", dashboard.get("status"))
        return dashboard

    totals = dashboard["totals"]

    print("\nSESSION OVERVIEW")
    print("Total sessions:", totals["sessions"])
    print("Currently authorized:", totals["authorized_sessions"])
    print("Expired:", totals["expired_sessions"])
    print("Blocked:", totals["blocked_sessions"])
    print("Invalid:", totals["invalid_sessions"])

    print("\nASSESSMENT OVERVIEW")
    print("Saved results:", totals["results"])
    print("Total findings:", totals["findings"])

    if totals["assessments"]:
        for assessment, count in sorted(totals["assessments"].items()):
            print(f"{assessment}: {count}")
    else:
        print("No saved assessments.")

    print("\nFINDINGS BY SEVERITY")
    if totals["severity"]:
        for severity, count in sorted(totals["severity"].items()):
            print(f"{severity}: {count}")
    else:
        print("No findings recorded.")

    print("\nSESSION DETAILS")

    if not dashboard["sessions"]:
        print("No saved audit sessions.")
    else:
        for number, session in enumerate(dashboard["sessions"], 1):
            print(f"\n{number}. {session['target']}")
            print("Session ID:", session["session_id"])
            print("Authorization:", session["authorization_status"])

            if session["authorization_reason"]:
                print("Authorization note:", session["authorization_reason"])

            print("Session status:", session["session_status"])
            print("Assessments:", session["assessment_count"])
            print("Findings:", session["finding_count"])

            if session["assessment_types"]:
                print("Completed assessment types:",
                      ", ".join(session["assessment_types"]))
            else:
                print("Completed assessment types: None")

            print("Last activity:", session["last_activity"])

            for result in session["results"]:
                print(
                    "  Result:",
                    result["result_id"],
                    "|",
                    result["assessment_type"],
                    "| Findings:",
                    result["finding_count"],
                )

    print("\nRECENT ACTIVITY")

    if not dashboard["recent_activity"]:
        print("No assessment activity recorded.")
    else:
        for activity in dashboard["recent_activity"]:
            print(
                activity["recorded_at"],
                "|",
                activity["assessment_type"],
                "|",
                activity["target"],
                "| Findings:",
                activity["finding_count"],
            )

    if totals["unreadable_results"]:
        print("\nUnreadable result files:", totals["unreadable_results"])

    if totals["orphaned_results"]:
        print("Results without a matching session:",
              totals["orphaned_results"])

    print("\n==============================================")

    select_session_drilldown(dashboard)

    return dashboard


def _extract_handshake_evidence(result):
    """Extract safe, metadata-only handshake observations."""
    assessment_type = result.get("assessment_type")

    configurations = {
        "OFFLINE_CAPTURE_ANALYSIS": {
            "source": "OFFLINE",
            "summary_category": "EAPOL_CAPTURE_SUMMARY",
            "network_category": "EAPOL_HANDSHAKE_OBSERVATION",
        },
        "LIVE_PASSIVE_HANDSHAKE_MONITORING": {
            "source": "LIVE",
            "summary_category": "LIVE_EAPOL_MONITOR_SUMMARY",
            "network_category": "LIVE_EAPOL_NETWORK_OBSERVATION",
        },
    }

    configuration = configurations.get(assessment_type)
    if configuration is None:
        return None

    findings = result.get("findings", [])
    if not isinstance(findings, list):
        findings = []

    summary = next(
        (
            finding for finding in findings
            if isinstance(finding, dict)
            and finding.get("category") == configuration["summary_category"]
        ),
        {},
    )

    networks = []

    for finding in findings:
        if (
            not isinstance(finding, dict)
            or finding.get("category") != configuration["network_category"]
        ):
            continue

        raw_counts = finding.get("message_counts", {})
        if not isinstance(raw_counts, dict):
            raw_counts = {}

        counts = {}
        for message in ("M1", "M2", "M3", "M4"):
            value = raw_counts.get(message, 0)
            counts[message] = (
                value if isinstance(value, int) and not isinstance(value, bool)
                and value >= 0 else 0
            )

        observed = finding.get("message_types_observed", [])
        missing = finding.get("message_types_missing", [])

        if not isinstance(observed, list):
            observed = []
        if not isinstance(missing, list):
            missing = []

        networks.append({
            "bssid": str(finding.get("bssid", "UNKNOWN")),
            "message_counts": counts,
            "message_types_observed": [
                item for item in observed
                if item in ("M1", "M2", "M3", "M4")
            ],
            "message_types_missing": [
                item for item in missing
                if item in ("M1", "M2", "M3", "M4")
            ],
            "assessment": str(
                finding.get("assessment", "NOT_ASSESSED")
            ),
        })

    total_frames = summary.get("total_eapol_key_frames", 0)
    if (
        isinstance(total_frames, bool)
        or not isinstance(total_frames, int)
        or total_frames < 0
    ):
        total_frames = 0

    return {
        "source": configuration["source"],
        "total_eapol_key_frames": total_frames,
        "status": str(summary.get("status", "NOT_AVAILABLE")),
        "networks": networks,
        "correlation_note": (
            "Message types are independent observations. "
            "M1-M4 observations do not prove one complete, "
            "correlated handshake."
        ),
    }


def get_session_drilldown(session_id):
    """Return the complete saved assessment history for one session."""

    dashboard = get_audit_dashboard_data()

    if dashboard.get("status") != "AVAILABLE":
        return {"status": "DASHBOARD_UNAVAILABLE"}

    session = next(
        (
            item for item in dashboard["sessions"]
            if item["session_id"] == session_id
        ),
        None,
    )

    if session is None:
        return {"status": "SESSION_NOT_FOUND"}

    results = []

    for summary in session["results"]:
        response = load_audit_result(summary["result_id"])

        if response.get("status") != "LOADED":
            continue

        result = response["result"]
        findings = result.get("findings", [])

        if not isinstance(findings, list):
            findings = []

        safe_findings = [
            {
                "category": finding.get("category", "UNKNOWN"),
                "observation": finding.get("observation", ""),
                "severity": finding.get("severity", "UNKNOWN"),
            }
            for finding in findings
            if isinstance(finding, dict)
        ]

        results.append({
            "result_id": result.get("result_id"),
            "assessment_type": result.get("assessment_type", "UNKNOWN"),
            "recorded_at": result.get("recorded_at", ""),
            "finding_count": len(safe_findings),
            "findings": safe_findings,
            "metadata": (
                result.get("metadata", {})
                if isinstance(result.get("metadata"), dict)
                else {}
            ),
        })
        results[-1]["handshake_evidence"] = (
            _extract_handshake_evidence(result)
        )

    results.sort(
        key=lambda item: item["recorded_at"],
        reverse=True,
    )

    return {
        "status": "AVAILABLE",
        "session": session,
        "results": results,
        "total_assessments": len(results),
        "total_findings": sum(
            result["finding_count"] for result in results
        ),
    }


def display_session_drilldown(session_id):
    """Display the saved history and findings for one session."""

    detail = get_session_drilldown(session_id)

    print("\n========== SESSION DRILL-DOWN ==========")

    if detail.get("status") != "AVAILABLE":
        print("Unable to inspect session:", detail.get("status"))
        return detail

    session = detail["session"]

    print("Target:", session["target"])
    print("Session ID:", session["session_id"])
    print("Scope:", session["scope"])
    print("Session status:", session["session_status"])
    print("Authorization:", session["authorization_status"])

    if session["authorization_reason"]:
        print("Authorization note:", session["authorization_reason"])

    print("\nASSESSMENT HISTORY")
    print("Assessments:", detail["total_assessments"])
    print("Findings:", detail["total_findings"])

    if not detail["results"]:
        print("No saved assessment results.")
    else:
        for number, result in enumerate(detail["results"], 1):
            print(f"\nAssessment {number}")
            print("Type:", result["assessment_type"])
            print("Result ID:", result["result_id"])
            print("Recorded:", result["recorded_at"])
            print("Findings:", result["finding_count"])

            if result["metadata"]:
                print("Metadata:")
                for key, value in result["metadata"].items():
                    print(f"  {key.replace('_', ' ').title()}: {value}")

            evidence = result.get("handshake_evidence")

            if evidence:
                print("\\n  HANDSHAKE EVIDENCE")
                print("  Source:", evidence["source"])
                print(
                    "  EAPOL-Key frames:",
                    evidence["total_eapol_key_frames"],
                )
                print("  Monitor status:", evidence["status"])

                for network in evidence["networks"]:
                    print("\\n  BSSID:", network["bssid"])
                    print("  Message counts:", network["message_counts"])
                    print(
                        "  Observed:",
                        ", ".join(network["message_types_observed"]) or "None",
                    )
                    print(
                        "  Missing:",
                        ", ".join(network["message_types_missing"]) or "None",
                    )
                    print("  Assessment:", network["assessment"])

                print("  Note:", evidence["correlation_note"])

            for finding_number, finding in enumerate(
                result["findings"], 1
            ):
                print(f"\n  Finding {finding_number}")
                print("  Category:", finding["category"])
                print("  Severity:", finding["severity"])
                print("  Observation:", finding["observation"])

    print("\n========================================")

    export_choice = input(
        "\nExport this session as a unified JSON report? (y/N): "
    ).strip().lower()

    if export_choice in ("y", "yes"):
        from auditing.reporting import export_unified_audit_report

        export_result = export_unified_audit_report(session_id)

        if export_result.get("status") == "EXPORTED":
            print("\nUnified report exported:")
            print("Path:", export_result["path"])
        else:
            print("\nReport export status:", export_result.get("status"))
            if export_result.get("reason"):
                print("Reason:", export_result["reason"])

    return detail


def select_session_drilldown(dashboard=None):
    """Allow the user to select a session from the dashboard."""

    if dashboard is None:
        dashboard = get_audit_dashboard_data()

    sessions = dashboard.get("sessions", [])

    if not sessions:
        return {"status": "NO_SESSIONS"}

    choice = input(
        "\nEnter session number to inspect (Enter to return): "
    ).strip()

    if not choice:
        return {"status": "CANCELLED"}

    if not choice.isdigit():
        print("Invalid session number.")
        return {"status": "INVALID_SELECTION"}

    index = int(choice) - 1

    if index < 0 or index >= len(sessions):
        print("Session number not found.")
        return {"status": "INVALID_SELECTION"}

    return display_session_drilldown(
        sessions[index]["session_id"]
    )
