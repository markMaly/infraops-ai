"""Adaptive recovery settings loaded from the process environment."""
import json
import os
import re

from resolver.domain.recovery.identity import adaptive_canonical_site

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
    raw_sites = env.get("INFRAOPS_ADAPTIVE_RECOVERY_SITES", "{}")

    def _site_pairs(pairs):
        sites = {}
        for site, value in pairs:
            if not isinstance(site, str) or not _ID.fullmatch(site) or len(site) > 64 or not isinstance(value, str) or value.upper() not in MODES:
                raise ValueError("invalid_adaptive_site_override")
            key = adaptive_canonical_site(site)
            value = value.upper()
            if key in sites and sites[key] != value:
                raise ValueError("conflicting_adaptive_site_override")
            sites[key] = value
        return sites
    try:
        sites = json.loads(raw_sites, object_pairs_hook=_site_pairs)
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid_adaptive_site_configuration") from exc
    if not isinstance(sites, dict):
        raise ValueError("invalid_adaptive_site_configuration")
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
    if isinstance(site, str) and adaptive_canonical_site(site) in cfg["sites"]:
        return cfg["sites"][adaptive_canonical_site(site)]
    return cfg["mode"]
