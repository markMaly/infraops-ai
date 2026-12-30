"""Runtime hooks for stability sampling and dependency refresh.

The incident worker calls these from the resolver tick. Default adaptive mode
stays DISABLED, so a disabled deployment does not sample or refresh.
"""
import sqlite3


def adaptive_runtime_maintenance_tick(database, sample_fn=None, mode_fn=None, config_fn=None, refresh_fn=None, now=None, process_fn=None):
    """Run due stability observation and an authorized dependency refresh."""
    results = {"stability": [], "refresh": None, "authority": "none"}
    process = process_fn if callable(process_fn) else globals().get("adaptive_process_stability_due")
    if callable(process):
        try:
            results["stability"] = list(process(database, sample_fn, mode_fn, now) or [])
        except (ValueError, TypeError, KeyError, sqlite3.Error):
            results["stability_error"] = "adaptive_stability_unavailable"
    if callable(refresh_fn) and callable(config_fn):
        try:
            settings = config_fn() or {}
            enabled = settings.get("mode") != "DISABLED" or any(
                value != "DISABLED" for value in (settings.get("sites") or {}).values()
            )
            if enabled:
                results["refresh"] = refresh_fn(database)
            else:
                results["refresh"] = {"skipped": True, "reason": "adaptive_recovery_disabled"}
        except (ValueError, TypeError, KeyError, sqlite3.Error):
            results["refresh_error"] = "dependency_refresh_unavailable"
    return results


def adaptive_runtime_select_strategy(database, case, target, strategy_fn, mode_fn=None, identity_fn=None, negatives_fn=None):
    """Select the recovery strategy for one incident target.

    Enforced sites consult negative memory. A lookup failure fails closed.
    """
    strategy = strategy_fn(database, case["fingerprint"], target["kind"], target["device"])
    mode = "DISABLED"
    if callable(mode_fn) and callable(identity_fn):
        try:
            identity = identity_fn(case, target)
            mode = mode_fn(identity["site"])
            if mode == "ENFORCED" and callable(negatives_fn):
                strategy = negatives_fn(
                    database,
                    case["fingerprint"],
                    target["kind"],
                    target["device"],
                    identity["action_id"],
                    identity["target_hash"],
                    identity["enrollment_digest"],
                )
        except (ValueError, TypeError, KeyError, sqlite3.Error):
            strategy = {
                **(strategy or {}),
                "eligible_fast_path": False,
                "failed_attempt_blocked": True,
                "failed_attempt_unknown": True,
            }
    return {"strategy": strategy or {}, "mode": mode, "authority": "none"}


def adaptive_runtime_diagnosis_gate(database, case, target, settings, correlations, strategy, quality, mode, apply_fn=None, hold_fn=None, fast_path_fn=None):
    """Decide whether an enforced diagnosis must hold before dispatch."""
    apply = apply_fn if callable(apply_fn) else globals().get("adaptive_apply_runtime_decision")
    hold_fn = hold_fn if callable(hold_fn) else globals().get("adaptive_enforced_hold")
    fast_path = fast_path_fn if callable(fast_path_fn) else globals().get("recovery_strategy_fast_path")
    if not callable(apply):
        return {"handled": False, "allow_fast": None, "adaptive": None, "hold": None, "authority": "none"}
    adaptive = apply(database, case, target, settings, correlations, bool(strategy and strategy.get("eligible_fast_path")))
    allow_fast = bool(
        callable(fast_path) and (quality is None or quality.get("allow_fast_path") is True)
        and fast_path(strategy, case, settings, correlations)
    )
    if adaptive and adaptive.get("mode") == "ENFORCED":
        allow_fast = not adaptive.get("block_dispatch") and bool(adaptive.get("allow_fast_path")) and allow_fast
    hold = None
    blocked = bool(adaptive and adaptive.get("mode") == "ENFORCED" and adaptive.get("block_dispatch") and not allow_fast)
    if blocked and callable(hold_fn):
        hold = hold_fn(database, case, target, adaptive)
    return {
        "handled": True,
        "allow_fast": allow_fast,
        "adaptive": adaptive,
        "hold": hold,
        "blocked": blocked,
        "explanation_sk": None if not hold else hold.get("explanation_sk"),
        "authority": "none",
    }
