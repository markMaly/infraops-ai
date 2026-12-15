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
    # P2-B: centralized enforcement must also pass (fail closed). Still not a
    # physical write — executor must further pass execution_admission.
    # Resolve via globals / importlib string path (no static package imports).
    try:
        evaluate_and_enforce = globals().get("evaluate_and_enforce")
        if not callable(evaluate_and_enforce):
            import importlib

            evaluate_and_enforce = getattr(
                importlib.import_module("resolver.domain.policies.enforcement"),
                "evaluate_and_enforce",
                None,
            )
        if not callable(evaluate_and_enforce):
            return False, "Enforcement unavailable (fail closed)"

        # Map legacy auto_policy modes onto canonical operating modes.
        # Never pass raw "safe"/"full" (unknown → Monitoring Only fail-closed).
        canonical_mode = {
            "safe": "automatic",
            "full": "autonomous",
        }.get(str(mode or "").strip().lower(), mode)
        decision = evaluate_and_enforce(
            {
                "intent": "mutate",
                "operating_mode": canonical_mode,
                "emergency_stop": False,
                "unified_stop_active": False,
                "freeze_intact": True,
                "physical_writes_requested": False,
                "evidence_age_seconds": float(checks.get("evidence_age_seconds") or 0.0),
                "budget_remaining": 1.0 if checks.get("attempt_budget_available") is True else 0.0,
                "in_maintenance_window": True,
                "device_authorized": checks.get("target_authorized") is True,
                "action_authorized": checks.get("registered") is True,
                "blast_radius_ok": checks.get("management_access_preserved") is True,
                "enrollment_ok": checks.get("parameters_valid") is True,
                "fencing_ok": checks.get("preconditions_passed") is True,
                "path_kind": "primary",
            }
        )
        if not decision.allow:
            return False, "Enforcement denied: " + str(decision.halt_reason)
    except Exception:
        return False, "Enforcement unavailable (fail closed)"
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
