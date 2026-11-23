from wireless.capability_assessment import run_readonly_command


def verify_monitor_mode_runtime(interface, command_runner=None):
    if not isinstance(interface, str) or not interface.strip():
        return {
            "status": "NOT_TESTED",
            "runtime_status": "NOT_TESTED",
            "reason": "A valid wireless interface is required.",
        }

    runner = command_runner or run_readonly_command

    result = runner(
        ["iw", "dev", interface, "info"]
    )

    if not isinstance(result, dict):
        return {
            "status": "BLOCKED",
            "runtime_status": "NOT_VERIFIED",
            "reason": "The command runner returned invalid evidence.",
        }

    command_status = result.get("status")
    output = result.get("output", "")

    if command_status != "AVAILABLE":
        status = (
            "BLOCKED"
            if command_status in ("RESTRICTED", "TIMEOUT")
            else "NOT_TESTED"
        )
        return {
            "status": status,
            "runtime_status": "NOT_VERIFIED",
            "reason": "The interface state could not be inspected.",
            "command_status": command_status,
        }

    if not isinstance(output, str):
        return {
            "status": "BLOCKED",
            "runtime_status": "NOT_VERIFIED",
            "reason": "The interface report is invalid.",
        }

    for line in output.splitlines():
        stripped = line.strip().lower()

        if stripped.startswith("type "):
            interface_type = stripped[5:].strip()

            if interface_type == "monitor":
                return {
                    "status": "VERIFIED",
                    "runtime_status": "VERIFIED",
                            "source": "SYSTEM_INTERFACE",
                    "interface": interface,
                    "observed_type": "monitor",
                    "evidence_source": "iw dev interface info",
                    "reason": "The interface is currently operating in monitor mode.",
                }

            return {
                "status": "NOT_TESTED",
                "runtime_status": "NOT_VERIFIED",
                "interface": interface,
                "observed_type": interface_type,
                "reason": (
                    "The interface is not currently in monitor mode. "
                    "Its ability to enter monitor mode has not been tested."
                ),
            }

    return {
        "status": "NOT_TESTED",
        "runtime_status": "NOT_VERIFIED",
        "reason": "No interface type was found in the command output.",
    }
