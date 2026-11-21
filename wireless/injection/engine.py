from wireless.injection.readiness import assess_injection_readiness


def prepare_injection_test(session_id):
    readiness = assess_injection_readiness(session_id)

    if readiness.get("status") != "ASSESSED":
        return {
            "status": "BLOCKED",
            "reason": readiness.get("reason", "Readiness assessment failed."),
            "readiness": readiness
        }

    if readiness.get("injection_ready") is not True:
        return {
            "status": "BLOCKED",
            "reason": "Packet injection prerequisites are not verified.",
            "readiness": readiness
        }

    return {
        "status": "ELIGIBLE_FOR_MANUAL_REVIEW",
        "reason": "Readiness checks passed. Explicit test review is still required.",
        "readiness": readiness
    }
