"""Pure authorization policy; call inside executor before any automatic write."""

def authorize_auto_write(mode, operation, checks):
    if mode not in ("safe", "full"):
        return False, "Invalid mode"
    if not isinstance(operation, dict) or not isinstance(checks, dict):
        return False, "Invalid policy input"
    for key in ("registered", "parameters_valid", "target_authorized",
                "preconditions_passed", "verification_available",
                "audit_available", "deduplication_acquired",
                "management_access_preserved", "attempt_budget_available"):
        if checks.get(key) is not True:
            return False, "Required gate failed: " + key
    if checks.get("emergency_stop") is not False:
        return False, "Emergency stop active or unknown"
    if operation.get("kind") != "write":
        return False, "Not a registered write operation"
    if mode == "safe":
        if operation.get("rollback_tested") is not True:
            return False, "Tested rollback required"
        if checks.get("rollback_ready") is not True:
            return False, "Rollback unavailable"
    return True, "Automatic write authorized by " + mode + " policy"


def authorize_live_auto_write(mode, operation, checks, admission):
    """Revalidate trusted executor evidence immediately before a forward write.

    The admission callback belongs to the enrolled adapter, never to an alert
    or model. Missing, stale, unavailable or non-boolean evidence denies.
    """
    allowed,reason=authorize_auto_write(mode,operation,checks)
    if not allowed:
        return allowed,reason
    if not callable(admission):
        return False,"Live admission evidence required"
    try:
        if admission() is not True:
            return False,"Live admission denied"
    except Exception:
        return False,"Live admission unavailable"
    return True,"Live automatic write authorized"
