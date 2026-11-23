from datetime import date


EVIDENCE_STATUSES = (
    "VERIFIED",
    "NOT_SUPPORTED",
    "NOT_VERIFIED"
)

CONFIDENCE_LEVELS = (
    "HIGH",
    "MEDIUM",
    "LOW"
)


def create_evidence(
    capability,
    status="NOT_VERIFIED",
    source="UNKNOWN",
    verified_on="UNKNOWN",
    confidence="LOW",
    details=""
):
    source_valid = isinstance(source, str) and bool(source.strip())

    if not source_valid:
        source = "UNKNOWN"

    if status not in EVIDENCE_STATUSES:
        status = "NOT_VERIFIED"

    if confidence not in CONFIDENCE_LEVELS:
        confidence = "LOW"

    if not isinstance(details, str):
        details = ""

    if status in ("VERIFIED", "NOT_SUPPORTED"):
        try:
            valid_date = (
                isinstance(verified_on, str)
                and date.fromisoformat(verified_on) <= date.today()
            )
        except ValueError:
            valid_date = False

        if not source_valid or not valid_date:
            status = "NOT_VERIFIED"
            confidence = "LOW"
            verified_on = "UNKNOWN"

    return {
        "capability": capability,
        "status": status,
        "source": source,
        "verified_on": verified_on,
        "confidence": confidence,
        "details": details
    }


def validate_evidence(record):
    if not isinstance(record, dict):
        return False

    required = (
        "capability",
        "status",
        "source",
        "verified_on",
        "confidence",
        "details"
    )

    if any(key not in record for key in required):
        return False

    if not isinstance(record["capability"], str):
        return False

    if record["status"] not in EVIDENCE_STATUSES:
        return False

    if record["confidence"] not in CONFIDENCE_LEVELS:
        return False

    if not all(
        isinstance(record[key], str)
        for key in ("source", "verified_on", "details")
    ):
        return False

    if record["status"] in ("VERIFIED", "NOT_SUPPORTED"):
        try:
            if date.fromisoformat(record["verified_on"]) > date.today():
                return False
        except ValueError:
            return False

        if not record["source"].strip() or record["source"] == "UNKNOWN":
            return False

    return True
