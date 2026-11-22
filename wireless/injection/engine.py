from wireless.injection.readiness import assess_injection_readiness


def prepare_injection_test(session_id):
    readiness = assess_injection_readiness(session_id)

    if readiness.get("status") != "ASSESSED":
        return {
            "status": "BLOCKED",
            "reason": readiness.get(
                "reason",
                "Readiness assessment failed."
            ),
            "readiness": readiness,
            "test_execution_status": "NOT_TESTED",
            "packet_transmission_status": "NOT_TESTED"
        }

    if readiness.get("injection_ready") is not True:
        return {
            "status": "BLOCKED",
            "reason": readiness.get("reason"),
            "readiness": readiness,
            "test_execution_status": "NOT_TESTED",
            "packet_transmission_status": "NOT_TESTED"
        }

    return {
        "status": "ELIGIBLE_FOR_MANUAL_REVIEW",
        "reason": (
            "Readiness checks passed. Explicit lab-scope review "
            "is required before any controlled test."
        ),
        "readiness": readiness,
        "test_execution_status": "NOT_TESTED",
        "packet_transmission_status": "NOT_TESTED"
    }
