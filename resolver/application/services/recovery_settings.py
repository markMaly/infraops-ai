"""Adaptive recovery settings loaded from the process environment."""
import json
import os
import re

MODES = ("DISABLED", "SHADOW", "ENFORCED")
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")

def adaptive_recovery_config(environ=None):
    env = os.environ if environ is None else environ
    def _int(name, default, lo, hi):
        raw = env.get(name)
        if raw in (None, ""):
            return default
        try:
            value = int(raw)
        except (TypeError, ValueError):
            return default
        return value if lo <= value <= hi else default
    mode = str(env.get("INFRAOPS_ADAPTIVE_RECOVERY_MODE") or "DISABLED").upper()
    if mode not in MODES:
        mode = "DISABLED"
    sites = {}
    raw_sites = env.get("INFRAOPS_ADAPTIVE_RECOVERY_SITES") or "{}"
    try:
        parsed = json.loads(raw_sites)
        if isinstance(parsed, dict):
            for site, value in parsed.items():
                if isinstance(site, str) and _ID.fullmatch(site) and str(value).upper() in MODES:
                    sites[site] = str(value).upper()
    except (TypeError, ValueError):
        sites = {}
    return {
        "mode": mode,
        "sites": sites,
        "failed_window": _int("INFRAOPS_ADAPTIVE_FAILED_WINDOW_SECONDS", 7 * 86400, 60, 30 * 86400),
        "relapse_cooldown": _int("INFRAOPS_ADAPTIVE_RELAPSE_COOLDOWN_SECONDS", 86400, 60, 7 * 86400),
        "checkpoint_m5": _int("INFRAOPS_ADAPTIVE_CHECKPOINT_M5_SECONDS", 300, 30, 3600),
        "checkpoint_m30": _int("INFRAOPS_ADAPTIVE_CHECKPOINT_M30_SECONDS", 1800, 60, 7200),
        "recurrence_window": _int("INFRAOPS_ADAPTIVE_RECURRENCE_SECONDS", 86400, 300, 7 * 86400),
        "freshness": _int("INFRAOPS_ADAPTIVE_FRESHNESS_SECONDS", 120, 15, 900),
        "checkpoint_tolerance": _int("INFRAOPS_ADAPTIVE_CHECKPOINT_TOLERANCE_SECONDS", 30, 0, 120),
        "clock_skew": 5,
        "retention": _int("INFRAOPS_ADAPTIVE_RETENTION_SECONDS", 90 * 86400, 86400, 365 * 86400),
        "diagnostic_budget": 3,
        "authority": "none",
        "production_go": False,
    }

def adaptive_recovery_mode(site=None, environ=None):
    cfg = adaptive_recovery_config(environ)
    if isinstance(site, str) and site in cfg["sites"]:
        return cfg["sites"][site]
    return cfg["mode"]
