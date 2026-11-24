from datetime import datetime, timezone


AUTHORIZATION_TYPES = (
    "OWNER",
    "ADMINISTRATOR",
    "EXPLICIT_PERMISSION",
)

PERMITTED_TESTS = (
    "PASSIVE_DIAGNOSTICS",
    "MONITOR_MODE_VERIFICATION",
    "CONTROLLED_INJECTION_VERIFICATION",
    "OFFLINE_CAPTURE_ANALYSIS",
    "PASSWORD_SECURITY_AUDIT",
    "ROUTER_CONFIGURATION_AUDIT",
    "SAVED_CREDENTIAL_RECOVERY",
    "LIVE_PASSIVE_HANDSHAKE_MONITORING",
)


def validate_authorization(session, required_test=None):
    if not isinstance(session, dict):
        return {
            "status": "INVALID",
            "reason": "Invalid audit session.",
        }

    if session.get("authorization_confirmed") is not True:
        return {
            "status": "BLOCKED",
            "reason": "Explicit authorization confirmation is required.",
        }

    authorization = session.get("authorization")

    if not isinstance(authorization, dict):
        return {
            "status": "BLOCKED",
            "reason": "A structured authorization record is required.",
        }

    auth_type = authorization.get("type")

    if auth_type not in AUTHORIZATION_TYPES:
        return {
            "status": "BLOCKED",
            "reason": "Invalid authorization type.",
        }

    if authorization.get("confirmed") is not True:
        return {
            "status": "BLOCKED",
            "reason": "Authorization has not been confirmed.",
        }

    target = session.get("target")
    scope = session.get("scope")

    if not isinstance(target, str) or not target.strip():
        return {"status": "BLOCKED", "reason": "Invalid target."}

    if not isinstance(scope, str) or not scope.strip():
        return {"status": "BLOCKED", "reason": "Invalid scope."}

    if authorization.get("target") != target:
        return {
            "status": "BLOCKED",
            "reason": "Authorization target does not match the session.",
        }

    if authorization.get("scope") != scope:
        return {
            "status": "BLOCKED",
            "reason": "Authorization scope does not match the session.",
        }

    permitted = authorization.get("permitted_tests")

    if not isinstance(permitted, list):
        return {
            "status": "BLOCKED",
            "reason": "Permitted tests are missing.",
        }

    if any(test not in PERMITTED_TESTS for test in permitted):
        return {
            "status": "BLOCKED",
            "reason": "Authorization contains an unsupported test.",
        }

    if required_test and required_test not in permitted:
        return {
            "status": "BLOCKED",
            "reason": "This test is outside the authorized scope.",
        }

    expires_at = authorization.get("expires_at")

    try:
        expiry = datetime.fromisoformat(
            expires_at.replace("Z", "+00:00")
        )

        if expiry.tzinfo is None:
            raise ValueError("Timezone required.")

        if expiry <= datetime.now(timezone.utc):
            return {
                "status": "EXPIRED",
                "reason": "Authorization has expired.",
            }

    except (AttributeError, TypeError, ValueError):
        return {
            "status": "BLOCKED",
            "reason": "Invalid authorization expiry.",
        }

    return {
        "status": "AUTHORIZED",
        "authorization_type": auth_type,
        "target": target,
        "scope": scope,
        "permitted_tests": permitted,
        "expires_at": expires_at,
    }
