from wireless.injection.engine import prepare_injection_test
from wireless.injection.results import save_injection_readiness
from wireless.injection.capability_verification import collect_injection_capability_verification, display_injection_capability_verification
from auditing.session_manager import create_audit_session, save_audit_session, list_audit_sessions
from auditing.audit_engine import evaluate_audit_readiness, record_audit_result, load_audit_result
from auditing.capture_reader import inspect_capture
from wireless.frame_analyzer import analyze_wireless_capture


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

    selected = input(
        "Enter permitted test numbers separated by commas: "
    ).strip()

    test_options = {
        "1": "PASSIVE_DIAGNOSTICS",
        "2": "MONITOR_MODE_VERIFICATION",
        "3": "CONTROLLED_INJECTION_VERIFICATION",
        "4": "OFFLINE_CAPTURE_ANALYSIS",
        "5": "PASSWORD_SECURITY_AUDIT",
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

    for number, finding in enumerate(result["findings"], 1):
        print(f"\nFinding {number}")
        print("Category:", finding.get("category", "UNKNOWN"))
        print("Observation:", finding.get("observation", ""))
        print("Severity:", finding.get("severity", "UNKNOWN"))



def analyze_capture_menu():
    print("\n========== OFFLINE CAPTURE ANALYSIS ==========")
    session_id = input("Enter saved authorized audit session ID: ").strip()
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
    print("Saved result ID:", result["result_id"])
    print("Note: These are offline capture observations, not live network findings.")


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
        print("8. Return to Main Menu")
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
            break
        else:
            print("\nInvalid option. Please try again.")
