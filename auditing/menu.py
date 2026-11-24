import getpass
from wireless.injection.engine import prepare_injection_test
from wireless.injection.results import save_injection_readiness
from wireless.injection.capability_verification import collect_injection_capability_verification, display_injection_capability_verification
from auditing.session_manager import create_audit_session, save_audit_session, list_audit_sessions, load_audit_session
from auditing.authorization import validate_authorization
from auditing.audit_engine import evaluate_audit_readiness, record_audit_result, load_audit_result
from auditing.capture_reader import inspect_capture
from wireless.frame_analyzer import analyze_wireless_capture
from wireless.password_assessment import assess_password_strength
from wireless.router_auditor import audit_router_config
from wireless.credential_recovery import recover_from_export, assess_credential_environment
from auditing.dashboard import display_audit_dashboard
from wireless.live_handshake_monitor import monitor_live_handshakes


def create_session_menu():
    print("\\n========== CREATE AUDIT SESSION ==========")

    target = input("Authorized target name: ").strip()
    scope = input("Authorized testing scope: ").strip()

    print("\\nAuthorization types:")
    print("1. OWNER")
    print("2. ADMINISTRATOR")
    print("3. EXPLICIT_PERMISSION")

    auth_choice = input("Select authorization type: ").strip()

    auth_types = {
        "1": "OWNER",
        "2": "ADMINISTRATOR",
        "3": "EXPLICIT_PERMISSION",
    }

    authorization_type = auth_types.get(auth_choice)

    if not authorization_type:
        print("Invalid authorization type.")
        return

    print("\\nAvailable tests:")
    print("1. PASSIVE_DIAGNOSTICS")
    print("2. MONITOR_MODE_VERIFICATION")
    print("3. CONTROLLED_INJECTION_VERIFICATION")
    print("4. OFFLINE_CAPTURE_ANALYSIS")
    print("5. PASSWORD_SECURITY_AUDIT")
    print("6. ROUTER_CONFIGURATION_AUDIT")
    print("7. SAVED_CREDENTIAL_RECOVERY")
    print("8. LIVE_PASSIVE_HANDSHAKE_MONITORING")

    selected = input(
        "Enter permitted test numbers separated by commas: "
    ).strip()

    test_options = {
        "1": "PASSIVE_DIAGNOSTICS",
        "2": "MONITOR_MODE_VERIFICATION",
        "3": "CONTROLLED_INJECTION_VERIFICATION",
        "4": "OFFLINE_CAPTURE_ANALYSIS",
        "5": "PASSWORD_SECURITY_AUDIT",
        "6": "ROUTER_CONFIGURATION_AUDIT",
        "7": "SAVED_CREDENTIAL_RECOVERY",
        "8": "LIVE_PASSIVE_HANDSHAKE_MONITORING",
    }

    try:
        permitted_tests = [
            test_options[item.strip()]
            for item in selected.split(",")
        ]
    except KeyError:
        print("Invalid test selection.")
        return

    expires_at = input(
        "Authorization expiry (ISO 8601 with timezone, "
        "e.g. 2027-01-01T00:00:00+00:00): "
    ).strip()

    confirmation = input(
        "Do you have permission to test this target? Type YES: "
    ).strip()

    session = create_audit_session(
        target,
        scope,
        confirmation == "YES",
        authorization_type=authorization_type,
        permitted_tests=permitted_tests,
        expires_at=expires_at,
    )

    if session.get("status") != "PLANNED":
        print("\\nSession creation failed:", session.get("status"))
        print(session.get("reason", ""))
        return

    result = save_audit_session(session)

    if result.get("status") == "SAVED":
        print("\\nAudit session created successfully.")
        print("Session ID:", session["session_id"])
    else:
        print("\\nSession could not be saved:", result.get("status"))
        print(result.get("reason", ""))


def list_sessions_menu():
    print("\n========== SAVED AUDIT SESSIONS ==========")

    result = list_audit_sessions()

    if result.get("status") != "AVAILABLE":
        print("Unable to retrieve audit sessions.")
        return

    if result.get("count", 0) == 0:
        print("No saved audit sessions.")
        return

    for session in result["sessions"]:
        print("\nSession ID:", session["session_id"])
        print("Target:", session["target"])
        print("Scope:", session["scope"])
        print("Status:", session["status"])
        print("Created:", session["created_at"])

    print("\nTotal sessions:", result["count"])


def evaluate_session_menu():
    print("\n========== AUDIT READINESS ==========")

    session_id = input("Enter saved session ID: ").strip()

    result = evaluate_audit_readiness(session_id)

    print("\nAssessment status:", result.get("status"))

    if result.get("status") != "ASSESSED":
        print("Reason:", result.get("reason", "Assessment unavailable"))
        return

    print("Target:", result["target"])
    print("Scope:", result["scope"])
    print("Passive assessment:", result["passive_assessment"])
    print("Active testing:", result["active_testing"])

    print("\nCapability details:")
    capabilities = result.get("capabilities", {})

    display = capabilities.get("monitor_mode", {})
    print("Monitor mode:", display.get("status", "UNKNOWN"))

    injection = capabilities.get("packet_injection", {})
    print("Packet injection:", injection.get("status", "UNKNOWN"))


def record_findings_menu():
    print("\n========== RECORD AUDIT FINDINGS ==========")

    session_id = input("Enter saved session ID: ").strip()

    assessment_type = input(
        "Assessment type (e.g. PASSIVE_ASSESSMENT): "
    ).strip()

    category = input("Finding category: ").strip()
    observation = input("Describe the observation: ").strip()
    severity = input("Severity (INFO/LOW/MEDIUM/HIGH): ").strip().upper()

    if not category or not observation:
        print("\nCategory and observation are required.")
        return

    if severity not in ("INFO", "LOW", "MEDIUM", "HIGH"):
        print("\nInvalid severity.")
        return

    findings = [{
        "category": category,
        "observation": observation,
        "severity": severity
    }]

    result = record_audit_result(
        session_id,
        assessment_type,
        findings
    )

    if result.get("status") == "SAVED":
        print("\nFindings saved successfully.")
        print("Result ID:", result["result_id"])
    else:
        print("\nUnable to save findings:", result.get("status"))


def view_result_menu():
    print("\n========== VIEW AUDIT RESULT ==========")

    result_id = input("Enter Result ID: ").strip()

    response = load_audit_result(result_id)

    if response.get("status") != "LOADED":
        print("\nUnable to load result:", response.get("status"))
        return

    result = response["result"]

    print("\nResult ID:", result["result_id"])
    print("Session ID:", result["session_id"])
    print("Assessment:", result["assessment_type"])
    print("Recorded:", result["recorded_at"])
    print("Finding count:", result["finding_count"])

    metadata = result.get("metadata", {})
    if metadata:
        print("\\nAssessment Metadata:")
        for key, value in metadata.items():
            print(f"{key.replace('_', ' ').title()}: {value}")

    for number, finding in enumerate(result["findings"], 1):
        print(f"\nFinding {number}")
        print("Category:", finding.get("category", "UNKNOWN"))
        print("Observation:", finding.get("observation", ""))
        print("Severity:", finding.get("severity", "UNKNOWN"))



def analyze_capture_menu():
    print("\n========== OFFLINE CAPTURE ANALYSIS ==========")
    session_id = input("Enter saved authorized audit session ID: ").strip()

    session_result = load_audit_session(session_id)
    if session_result.get("status") != "LOADED":
        print("\nAudit session unavailable:", session_result.get("status"))
        return

    authorization = validate_authorization(
        session_result.get("session"),
        required_test="OFFLINE_CAPTURE_ANALYSIS",
    )

    if authorization.get("status") != "AUTHORIZED":
        print("\nCapture analysis not authorized:", authorization.get("status"))
        print(authorization.get("reason", "Authorization validation failed."))
        return

    file_path = input("Enter PCAP/PCAPNG file path: ").strip()

    capture = inspect_capture(file_path)
    if capture.get("status") != "ANALYZED":
        print("\nCapture validation failed:", capture.get("status"))
        print(capture.get("reason", ""))
        return

    analysis = analyze_wireless_capture(file_path)
    if analysis.get("status") != "ANALYZED":
        print("\nCapture analysis failed:", analysis.get("status"))
        print(analysis.get("reason", ""))
        return

    findings = []
    for network in analysis.get("networks", []):
        warnings = network.get("security_warnings", [])
        severity_order = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}
        severity = max(
            (warning.get("severity", "INFO") for warning in warnings),
            key=lambda value: severity_order.get(value, 0),
            default="INFO"
        )
        findings.append({
            "category": "WIRELESS_SECURITY_OBSERVATION",
            "observation": (
                "Offline capture advertised security: "
                + str(network.get("security", "UNKNOWN"))
            ),
            "severity": severity,
            "source_capture": capture["filename"],
            "ssid": network.get("ssid"),
            "bssid": network.get("bssid"),
            "security": network.get("security"),
            "security_warnings": warnings
        })

    # Save passive EAPOL-Key observations without storing sensitive key material.
    handshake = analysis.get("handshake_analysis", {})

    findings.append({
        "category": "EAPOL_CAPTURE_SUMMARY",
        "observation": "Passive EAPOL-Key frame analysis",
        "severity": "INFO",
        "status": handshake.get("status", "NOT_AVAILABLE"),
        "total_eapol_key_frames": handshake.get(
            "total_eapol_key_frames", 0
        ),
        "unassociated_frames": handshake.get(
            "unassociated_frames", 0
        ),
        "unclassified_frames": handshake.get(
            "unclassified_frames", 0
        ),
        "raw_payload_stored": False,
        "sensitive_key_material_stored": False,
    })

    for network in handshake.get("networks", []):
        findings.append({
            "category": "EAPOL_HANDSHAKE_OBSERVATION",
            "observation": "Passive EAPOL-Key message-type observations",
            "severity": "INFO",
            "bssid": network.get("bssid"),
            "message_counts": network.get("message_counts", {}),
            "message_types_observed": network.get(
                "message_types_observed", []
            ),
            "message_types_missing": network.get(
                "message_types_missing", []
            ),
            "assessment": network.get(
                "assessment", "NOT_ASSESSED"
            ),
            "all_four_message_types_observed": network.get(
                "all_four_message_types_observed", False
            ),
            "raw_payload_stored": False,
            "sensitive_key_material_stored": False,
        })

    result = record_audit_result(
        session_id,
        "OFFLINE_CAPTURE_ANALYSIS",
        findings
    )

    if result.get("status") != "SAVED":
        print("\nUnable to save analysis:", result.get("status"))
        return

    print("\nOffline capture analysis completed.")
    print("Capture:", capture["filename"])
    print("Packets:", capture["packet_count"])
    print("Wireless frames:", capture["wireless_frame_count"])
    print("Networks:", analysis.get("network_count", 0))

    print("\n========== EAPOL HANDSHAKE ANALYSIS ==========")
    print("EAPOL-Key status:", handshake.get("status", "NOT_AVAILABLE"))
    print(
        "EAPOL-Key frames:",
        handshake.get("total_eapol_key_frames", 0)
    )
    print("Unassociated frames:", handshake.get("unassociated_frames", 0))
    print("Unclassified frames:", handshake.get("unclassified_frames", 0))

    for network in handshake.get("networks", []):
        print("\nBSSID:", network.get("bssid", "UNKNOWN"))
        counts = network.get("message_counts", {})

        for message in ("M1", "M2", "M3", "M4"):
            print(
                message + ":",
                counts.get(message, 0),
                "frame(s)"
            )

        print(
            "Observed:",
            ", ".join(network.get("message_types_observed", [])) or "None"
        )
        print(
            "Missing:",
            ", ".join(network.get("message_types_missing", [])) or "None"
        )
        print("Assessment:", network.get("assessment", "NOT_ASSESSED"))

    print("Raw EAPOL payload: NOT DISPLAYED")
    print("Sensitive key material: REDACTED")
    print("Saved result ID:", result["result_id"])
    print("Note: These are offline capture observations, not live network findings.")


def router_configuration_audit_menu():
    print("\n========== ROUTER CONFIGURATION AUDIT ==========")

    session_id = input("Enter authorized audit session ID: ").strip()
    session_result = load_audit_session(session_id)

    if session_result.get("status") != "LOADED":
        print("Audit session unavailable:", session_result.get("status"))
        return

    authorization = validate_authorization(
        session_result.get("session"),
        required_test="ROUTER_CONFIGURATION_AUDIT",
    )

    if authorization.get("status") != "AUTHORIZED":
        print("Router audit not authorized:", authorization.get("status"))
        print(authorization.get("reason", "Authorization validation failed."))
        return

    file_path = input("Router configuration export path: ").strip()
    assessment = audit_router_config(file_path)

    if assessment.get("status") != "ANALYZED":
        print("Router configuration assessment failed:", assessment.get("status"))
        return

    result = record_audit_result(
        session_id,
        "ROUTER_CONFIGURATION_AUDIT",
        assessment["findings"],
        metadata={
            "settings_inspected": assessment["settings_inspected"],
            "finding_count": assessment["finding_count"],
            "secrets_disclosed": assessment["secrets_disclosed"],
        },
    )

    if result.get("status") != "SAVED":
        print("Unable to save router audit:", result.get("status"))
        return

    print("\nRouter configuration audit completed.")
    print("Settings inspected:", ", ".join(assessment["settings_inspected"]) or "None")
    print("Findings:", assessment["finding_count"])
    print("Secrets disclosed:", assessment["secrets_disclosed"])
    print("Saved result ID:", result["result_id"])

    for finding in assessment["findings"]:
        print("\n", finding["severity"], "-", finding["category"])
        print(finding["observation"])
        print("Recommendation:", finding["recommendation"])


def password_assessment_menu():
    print("\n========== PASSWORD SECURITY ASSESSMENT ==========")

    session_id = input("Enter saved authorized audit session ID: ").strip()
    session_result = load_audit_session(session_id)

    if session_result.get("status") != "LOADED":
        print("\nAudit session unavailable:", session_result.get("status"))
        return

    authorization = validate_authorization(
        session_result.get("session"),
        required_test="PASSWORD_SECURITY_AUDIT",
    )

    if authorization.get("status") != "AUTHORIZED":
        print("\nPassword assessment not authorized:", authorization.get("status"))
        print(authorization.get("reason", "Authorization validation failed."))
        return

    password = getpass.getpass("Enter password for local assessment (hidden): ")
    assessment = assess_password_strength(password)
    del password

    if assessment.get("status") != "ASSESSED":
        print("\nPassword assessment failed:", assessment.get("status"))
        return

    severity = {
        "WEAK": "HIGH",
        "MODERATE": "MEDIUM",
        "STRONG": "INFO",
    }.get(assessment["rating"], "INFO")

    finding = {
        "category": "PASSWORD_SECURITY_ASSESSMENT",
        "observation": "Local password strength assessment completed.",
        "severity": severity,
        "rating": assessment["rating"],
        "score": assessment["score"],
        "length": assessment["length"],
        "findings": assessment["findings"],
        "recommendations": assessment["recommendations"],
        "password_disclosed": False,
    }

    result = record_audit_result(
        session_id,
        "PASSWORD_SECURITY_AUDIT",
        [finding],
    )

    if result.get("status") != "SAVED":
        print("\nUnable to save assessment:", result.get("status"))
        return

    print("\nPassword assessment completed.")
    print("Rating:", assessment["rating"])
    print("Score:", assessment["score"], "/ 100")
    print("Findings:", len(assessment["findings"]))
    print("Saved result ID:", result["result_id"])
    print("Password stored: No")




def saved_credential_recovery_menu():
    print("\n========== SAVED CREDENTIAL RECOVERY ==========")

    session_id = input("Enter authorized audit session ID: ").strip()
    session_result = load_audit_session(session_id)

    if session_result.get("status") != "LOADED":
        print("Audit session unavailable:", session_result.get("status"))
        return

    authorization = validate_authorization(
        session_result.get("session"),
        required_test="SAVED_CREDENTIAL_RECOVERY",
    )

    if authorization.get("status") != "AUTHORIZED":
        print("Credential recovery not authorized:", authorization.get("status"))
        print(authorization.get("reason", "Authorization validation failed."))
        return

    environment = assess_credential_environment()
    print("Credential-store environment:", environment["status"])
    print(environment["reason"])

    file_path = input("Path to your Wi-Fi configuration export: ").strip()
    assessment = recover_from_export(file_path)

    if assessment.get("status") != "RECOVERED":
        print("Recovery result:", assessment.get("status"))
        return

    # Only non-secret metadata is persisted.
    findings = [{
        "category": "SAVED_CREDENTIAL_RECOVERY",
        "observation": (
            "Credentials were found in a user-provided configuration export."
        ),
        "severity": "INFO",
        "network_count": assessment["network_count"],
        "source": "USER_PROVIDED_EXPORT",
        "plaintext_credentials_stored": False,
    }]

    result = record_audit_result(
        session_id,
        "SAVED_CREDENTIAL_RECOVERY",
        findings,
    )

    if result.get("status") != "SAVED":
        print("Unable to save audit result:", result.get("status"))
        return

    print("\nNetworks found:", assessment["network_count"])
    print("Saved audit result:", result["result_id"])
    print("Plaintext credentials stored in audit: No")

    reveal = input("Reveal recovered credentials on screen? Type YES: ").strip()

    if reveal == "YES":
        for item in assessment["credentials"]:
            print("\nNetwork:", item["ssid"])
            if item["credential_available"]:
                print("Credential:", item["credential"])
            else:
                print("Credential: Not present in export.")

    # Drop references to recovered secrets after the workflow.
    for item in assessment["credentials"]:
        item["credential"] = None
    del assessment


def injection_readiness_menu():
    print("\n========== INJECTION READINESS ==========")
    session_id = input("Enter saved authorized session ID: ").strip()
    preparation = prepare_injection_test(session_id)
    readiness = preparation.get("readiness", {})

    if readiness.get("status") != "ASSESSED":
        print("\nAssessment failed:", readiness.get("status"))
        print("Reason:", preparation.get("reason", "Unavailable"))
        return

    display_injection_capability_verification(
        readiness["capability_report"]
    )
    print("\nTarget:", readiness["target"])
    print("Scope:", readiness["scope"])
    print("Hardware:", readiness["hardware_status"])
    print("Driver:", readiness["driver_status"])
    print("Monitor mode:", readiness["monitor_mode"])
    print("Packet injection:", readiness["packet_injection"])
    print("Injection ready:", readiness["injection_ready"])
    print("Preparation:", preparation["status"])
    print("Test execution:", preparation["test_execution_status"])
    print("Packet transmission:", preparation["packet_transmission_status"])

    result = save_injection_readiness(session_id, readiness)
    if result.get("status") == "SAVED":
        print("\nAssessment saved.")
        print("Result ID:", result["result_id"])
    else:
        print("\nUnable to save assessment:", result.get("status"))


def export_unified_audit_report_menu():
    """Export a metadata-safe report for a selected audit session."""

    print("\n========== UNIFIED REPORT EXPORT ==========")

    session_id = input("Enter audit session ID: ").strip()

    if not session_id:
        print("No session ID supplied.")
        return {"status": "CANCELLED"}

    from auditing.reporting import export_unified_audit_report

    result = export_unified_audit_report(session_id)

    if result.get("status") == "EXPORTED":
        print("\nReport exported successfully.")
        print("Path:", result["path"])
        print("Assessments:", result["assessment_count"])
        print("Findings:", result["finding_count"])
    else:
        print("\nExport status:", result.get("status"))
        if result.get("reason"):
            print("Reason:", result["reason"])
        if result.get("path"):
            print("Existing path:", result["path"])

    return result


def show_audit_menu():
    while True:
        print("\n========== WIRELESSLAB AUDITING ==========")
        print("1. Create Audit Session")
        print("2. List Audit Sessions")
        print("3. Evaluate Audit Readiness")
        print("4. Record Audit Findings")
        print("5. View Saved Audit Result")
        print("6. Analyze Offline Wireless Capture")
        print("7. Injection Readiness Assessment")
        print("8. Password Security Assessment")
        print("9. Router Configuration Audit")
        print("10. Saved Credential Recovery")
        print("11. Unified Audit Dashboard")
        print("12. Live Passive Handshake Monitoring")
        print("13. Export Unified Audit Report")
        print("14. Return to Main Menu")
        choice = input("\nSelect an option: ").strip()
        if choice == "1":
            create_session_menu()
        elif choice == "2":
            list_sessions_menu()
        elif choice == "3":
            evaluate_session_menu()
        elif choice == "4":
            record_findings_menu()
        elif choice == "5":
            view_result_menu()
        elif choice == "6":
            analyze_capture_menu()
        elif choice == "7":
            injection_readiness_menu()
        elif choice == "8":
            password_assessment_menu()
        elif choice == "9":
            router_configuration_audit_menu()
        elif choice == "10":
            saved_credential_recovery_menu()
        elif choice == "11":
            display_audit_dashboard()
        elif choice == "12":
            live_passive_handshake_monitor_menu()
        elif choice == "13":
            export_unified_audit_report_menu()
        elif choice == "14":
            break
        else:
            print("\nInvalid option. Please try again.")


def live_passive_handshake_monitor_menu():
    print("\n========== LIVE PASSIVE HANDSHAKE MONITOR ==========")

    session_id = input("Enter authorized audit session ID: ").strip()

    session_result = load_audit_session(session_id)

    if session_result.get("status") != "LOADED":
        print("Session unavailable.")
        return

    session = session_result["session"]

    authorization = validate_authorization(
        session,
        required_test="LIVE_PASSIVE_HANDSHAKE_MONITORING",
    )

    if authorization.get("status") != "AUTHORIZED":
        print("\nMonitoring blocked.")
        print("Status:", authorization.get("status"))
        print("Reason:", authorization.get("reason"))
        return

    interface = input(
        "Existing monitor-mode wireless interface: "
    ).strip()

    duration_text = input(
        "Observation duration in seconds (1-300, default 30): "
    ).strip()

    duration = 30 if not duration_text else (
        int(duration_text) if duration_text.isdigit() else 0
    )

    result = monitor_live_handshakes(interface, duration)

    findings = [{
        "category": "LIVE_EAPOL_MONITOR_SUMMARY",
        "observation": (
            "Live passive EAPOL metadata observation completed."
        ),
        "severity": "INFO",
        "status": result.get("status"),
        "interface": interface,
        "duration_seconds": duration,
        "total_eapol_key_frames": result.get(
            "total_eapol_key_frames", 0
        ),
        "unassociated_frames": result.get(
            "unassociated_frames", 0
        ),
        "unclassified_frames": result.get(
            "unclassified_frames", 0
        ),
        "raw_payload_stored": False,
        "sensitive_key_material_stored": False,
    }]

    for network in result.get("networks", []):
        findings.append({
            "category": "LIVE_EAPOL_NETWORK_OBSERVATION",
            "bssid": network["bssid"],
            "message_counts": network["message_counts"],
            "message_types_observed": network[
                "message_types_observed"
            ],
            "message_types_missing": network[
                "message_types_missing"
            ],
            "assessment": network["assessment"],
            "raw_payload_stored": False,
            "sensitive_key_material_stored": False,
        })

    saved = record_audit_result(
        session_id,
        "LIVE_PASSIVE_HANDSHAKE_MONITORING",
        findings,
        metadata={
            "interface": interface,
            "duration_seconds": duration,
            "monitor_status": result.get("status"),
            "raw_payload_stored": False,
            "sensitive_key_material_stored": False,
        },
    )

    print("\nMonitoring status:", result.get("status"))

    if result.get("reason"):
        print("Reason:", result["reason"])

    print(
        "EAPOL-Key frames:",
        result.get("total_eapol_key_frames", 0),
    )

    for network in result.get("networks", []):
        print("\nBSSID:", network["bssid"])
        print("Message counts:", network["message_counts"])
        print("Observed:", network["message_types_observed"])
        print("Missing:", network["message_types_missing"])
        print("Assessment:", network["assessment"])

    if saved.get("status") == "SAVED":
        print("\nAssessment saved.")
        print("Result ID:", saved["result_id"])
    else:
        print("\nAssessment could not be saved:", saved.get("status"))

    print("\nRaw authentication payloads were not stored.")
