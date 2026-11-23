def assess_monitor_mode_state(interface, capability, observation):
    if not isinstance(interface, str) or not interface.strip():
        return {
            "status": "NOT_VERIFIED",
            "reason": "A valid wireless interface is required.",
        }

    if not isinstance(capability, dict):
        capability = {}

    if not isinstance(observation, dict):
        observation = {}

    supported = capability.get("status") == "DRIVER_REPORTED"

    observed = (
        observation.get("source") == "SYSTEM_INTERFACE"
        and observation.get("runtime_status") == "VERIFIED"
        and observation.get("interface") == interface
        and observation.get("observed_type") == "monitor"
        and observation.get("evidence_source") == "iw dev interface info"
    )

    if observed:
        return {
            "status": "CURRENTLY_ACTIVE",
            "interface": interface,
            "support_status": "DRIVER_REPORTED" if supported else "NOT_VERIFIED",
            "runtime_status": "VERIFIED",
            "transition_test": "NOT_TESTED",
            "reason": "Monitor mode is currently active.",
        }

    if supported:
        return {
            "status": "SUPPORTED_NOT_VERIFIED_ACTIVE",
            "interface": interface,
            "support_status": "DRIVER_REPORTED",
            "runtime_status": "NOT_VERIFIED",
            "transition_test": "NOT_TESTED",
            "reason": (
                "The PHY advertises monitor-mode support, "
                "but active operation has not been verified."
            ),
        }

    return {
        "status": "SUPPORT_NOT_VERIFIED",
        "interface": interface,
        "support_status": "NOT_VERIFIED",
        "runtime_status": "NOT_VERIFIED",
        "transition_test": "NOT_TESTED",
        "reason": "Monitor-mode support has not been established.",
    }
