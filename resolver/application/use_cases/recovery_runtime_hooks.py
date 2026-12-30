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
