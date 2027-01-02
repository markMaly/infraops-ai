"""Configurable cache policy. TTL is a fallback; events invalidate first."""
import os
import random


CACHE_SCHEMA_VERSION = "1"
NON_CACHEABLE_KINDS = frozenset({
    "authentication",
    "authorization",
    "emergency_stop",
    "quarantine",
    "execution_approval",
    "recovery_dispatch",
    "credential_revocation",
    "credential_activation",
    "lease_ownership",
    "fencing_token",
    "transaction_ownership",
    "independent_verification",
    "recovery_stability",
    "production_authorization",
    "password",
    "ssh_private_key",
    "nordpass_master_password",
    "api_token",
    "decrypted_secret",
    "session_cookie",
    "authorization_header",
    "unredacted_jira",
})

DEFAULT_TTLS = {
    "dashboard": 5,
    "health": 5,
    "topology": 60,
    "jira": 300,
    "similarity": 60,
    "recurring": 60,
    "preferences": 300,
    "integrations": 600,
    "nordpass_metadata": 300,
    "reporting": 30,
    "recommendations": 60,
}

MAX_TTLS = {
    "dashboard": 60,
    "health": 30,
    "topology": 300,
    "jira": 600,
    "similarity": 120,
    "recurring": 120,
    "preferences": 600,
    "integrations": 1800,
    "nordpass_metadata": 600,
    "reporting": 120,
    "recommendations": 120,
}

SWR_ALLOWED = frozenset({"reporting", "jira", "integrations"})
NEGATIVE_ALLOWED = frozenset({"jira", "reporting", "integrations"})


def _cache_env_int(name, default, lo, hi, environ=None):
    env = os.environ if environ is None else environ
    try:
        value = int(env.get(name) or default)
    except (TypeError, ValueError):
        value = default
    return value if lo <= value <= hi else default


def _cache_env_flag(name, default, environ=None):
    env = os.environ if environ is None else environ
    raw = env.get(name)
    if raw in (None, ""):
        return default
    return str(raw).strip().lower() in ("1", "true", "yes", "on")


def cache_runtime_config(environ=None):
    env = os.environ if environ is None else environ
    return {
        "enabled": _cache_env_flag("INFRAOPS_CACHE_ENABLED", True, env),
        "l1_max_entries": _cache_env_int("INFRAOPS_CACHE_L1_MAX_ENTRIES", 2000, 16, 100000, env),
        "l1_max_memory_mb": _cache_env_int("INFRAOPS_CACHE_L1_MAX_MEMORY_MB", 64, 1, 1024, env),
        "redis_enabled": _cache_env_flag("INFRAOPS_CACHE_REDIS_ENABLED", False, env),
        "redis_timeout_ms": _cache_env_int("INFRAOPS_CACHE_REDIS_TIMEOUT_MS", 200, 20, 5000, env),
        "default_ttl_seconds": _cache_env_int("INFRAOPS_CACHE_DEFAULT_TTL_SECONDS", 60, 1, 3600, env),
        "dashboard_ttl_seconds": _cache_env_int("INFRAOPS_CACHE_DASHBOARD_TTL_SECONDS", DEFAULT_TTLS["dashboard"], 1, MAX_TTLS["dashboard"], env),
        "topology_ttl_seconds": _cache_env_int("INFRAOPS_CACHE_TOPOLOGY_TTL_SECONDS", DEFAULT_TTLS["topology"], 1, MAX_TTLS["topology"], env),
        "jira_ttl_seconds": _cache_env_int("INFRAOPS_CACHE_JIRA_TTL_SECONDS", DEFAULT_TTLS["jira"], 1, MAX_TTLS["jira"], env),
        "ttl_jitter_percent": _cache_env_int("INFRAOPS_CACHE_TTL_JITTER_PERCENT", 10, 0, 50, env),
        "metrics_flush_seconds": _cache_env_int("INFRAOPS_METRICS_FLUSH_SECONDS", 30, 1, 3600, env),
        "prefetch_enabled": _cache_env_flag("INFRAOPS_CACHE_PREFETCH_ENABLED", True, env),
        "warmup_enabled": _cache_env_flag("INFRAOPS_CACHE_WARMUP_ENABLED", True, env),
        "max_object_bytes": _cache_env_int("INFRAOPS_CACHE_MAX_OBJECT_BYTES", 262144, 1024, 4194304, env),
        "redis_url_configured": bool((env.get("INFRAOPS_CACHE_REDIS_URL") or "").strip()),
        "namespace": (env.get("INFRAOPS_CACHE_NAMESPACE") or "infraops").strip() or "infraops",
        "deployment": (env.get("INFRAOPS_DEPLOYMENT") or "local").strip() or "local",
    }


def cache_ttl_for(kind, environ=None, *, access_count=0, change_count=0, incident_active=False):
    cfg = cache_runtime_config(environ)
    mapping = {
        "dashboard": cfg["dashboard_ttl_seconds"],
        "health": min(DEFAULT_TTLS["health"], MAX_TTLS["health"]),
        "topology": cfg["topology_ttl_seconds"],
        "jira": cfg["jira_ttl_seconds"],
        "similarity": DEFAULT_TTLS["similarity"],
        "recurring": DEFAULT_TTLS["recurring"],
        "preferences": DEFAULT_TTLS["preferences"],
        "integrations": DEFAULT_TTLS["integrations"],
        "nordpass_metadata": DEFAULT_TTLS["nordpass_metadata"],
        "reporting": DEFAULT_TTLS["reporting"],
        "recommendations": DEFAULT_TTLS["recommendations"],
    }
    ttl = mapping.get(kind, cfg["default_ttl_seconds"])
    reason = "configured_default"
    if incident_active and kind in ("dashboard", "health", "recommendations"):
        ttl = max(1, min(ttl, 5))
        reason = "active_incident_freshness"
    elif change_count >= 8 and kind in ("dashboard", "health", "jira"):
        ttl = max(1, ttl // 2)
        reason = "high_change_frequency"
    elif access_count >= 20 and kind in ("topology", "integrations", "preferences"):
        ttl = min(MAX_TTLS.get(kind, ttl), int(ttl * 1.5) or ttl)
        reason = "stable_high_access"
    lo = 1
    hi = MAX_TTLS.get(kind, cfg["default_ttl_seconds"])
    ttl = max(lo, min(hi, int(ttl)))
    jitter = cfg["ttl_jitter_percent"]
    if jitter:
        spread = max(1, int(ttl * jitter / 100.0))
        ttl = max(1, ttl + random.randint(-spread, spread))
    return {"ttl_seconds": ttl, "reason": reason, "kind": kind, "adaptive": True}


def cache_kind_allowed(kind):
    return kind not in NON_CACHEABLE_KINDS


def cache_swr_allowed(kind):
    return kind in SWR_ALLOWED


def cache_negative_allowed(kind):
    return kind in NEGATIVE_ALLOWED


def cache_build_key(*, kind, environment=None, site=None, user_id=None, entity=None, filters=None, revisions=None, environ=None):
    cfg = cache_runtime_config(environ)
    revisions = revisions if isinstance(revisions, dict) else {}
    filters = filters if isinstance(filters, dict) else {}
    parts = [
        cfg["namespace"],
        CACHE_SCHEMA_VERSION,
        cfg["deployment"],
        str(kind or "unknown"),
        str(environment or "default"),
        str(site or "default"),
        str(user_id or "anonymous"),
        str(revisions.get("auth_scope") or "0"),
        str(entity or "-"),
        str(revisions.get("config") or "0"),
        str(revisions.get("graph") or "0"),
        str(revisions.get("evidence") or "0"),
    ]
    for key in sorted(filters):
        value = filters[key]
        if value in (None, ""):
            continue
        parts.append(str(key) + "=" + str(value)[:80])
    return "|".join(parts)
