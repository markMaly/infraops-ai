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
