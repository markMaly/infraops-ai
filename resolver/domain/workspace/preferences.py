"""Per-user workspace preference schema and safe localStorage migration."""
import re

WORKSPACE_MODES = ("SIMPLE", "ADVANCED", "NOC")
WORKSPACE_THEMES = ("system", "light", "dark", "oled")
WORKSPACE_DENSITIES = ("comfortable", "compact")
WORKSPACE_LANGS = ("en", "sk")
WORKSPACE_LANDINGS = (
    "home", "incidents", "infrastructure", "topology", "resolutions",
    "problems", "jira", "timeline", "jarvis", "settings",
)
WORKSPACE_WIDGETS = (
    "status", "incidents", "approvals", "quick", "activity", "budget",
    "summary", "favorites", "notifications", "recommendations",
    "health", "alerts", "recoveries", "wan", "servers", "storage",
    "docker", "smarthome", "integrations", "credentials", "jira",
    "problems", "cache", "eventbus",
)
_WORKSPACE_PREF_ID = re.compile(r"[A-Za-z0-9_.:@-]{1,128}")
_WORKSPACE_PREF_SITE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def workspace_preference_defaults():
    return {
        "name": "",
        "workspace": "JARVIS",
        "theme": "system",
        "density": "comfortable",
        "accent": "sky",
        "lang": "en",
        "landing": "home",
        "mode": "SIMPLE",
        "environment": "default",
        "favorites": [],
        "favorite_services": [],
        "favorite_actions": [],
        "recent_systems": [],
        "widgets": ["summary", "incidents", "recommendations", "favorites", "notifications"],
        "widget_order": ["summary", "incidents", "recommendations", "favorites", "notifications"],
        "widget_hidden": [],
        "widget_sizes": {},
        "saved_filters": {},
        "notifications": {"in_app": True, "critical_only": False},
        "learning_opt_in": False,
        "reduced_motion": False,
    }


def _clip_list(value, allowed=None, limit=32):
    if not isinstance(value, list):
        return []
    out = []
    seen = set()
    for item in value:
        if not isinstance(item, str) or not _WORKSPACE_PREF_ID.fullmatch(item):
            continue
        if allowed is not None and item not in allowed:
            continue
        if item in seen:
            continue
        seen.add(item)
        out.append(item)
        if len(out) >= limit:
            break
    return out


def workspace_preference_validate(payload, *, user_id, environment):
    if not isinstance(user_id, str) or not _WORKSPACE_PREF_ID.fullmatch(user_id):
        raise ValueError("invalid_user")
    env = environment if isinstance(environment, str) and _WORKSPACE_PREF_SITE.fullmatch(environment) else "default"
    base = workspace_preference_defaults()
    if not isinstance(payload, dict):
        raise ValueError("invalid_preferences")
    name = payload.get("name", base["name"])
    if not isinstance(name, str):
        raise ValueError("invalid_name")
    workspace = payload.get("workspace", base["workspace"])
    if not isinstance(workspace, str):
        raise ValueError("invalid_workspace")
    theme = payload.get("theme", base["theme"])
    if theme not in WORKSPACE_THEMES:
        theme = base["theme"]
    density = payload.get("density", base["density"])
    if density not in WORKSPACE_DENSITIES:
        density = base["density"]
    lang = payload.get("lang", base["lang"])
    if lang not in WORKSPACE_LANGS:
        lang = base["lang"]
    landing = payload.get("landing", base["landing"])
    if landing not in WORKSPACE_LANDINGS:
        landing = base["landing"]
    mode = str(payload.get("mode", base["mode"])).upper()
    if mode not in WORKSPACE_MODES:
        mode = base["mode"]
    accent = payload.get("accent", base["accent"])
    if accent not in ("teal", "sky", "amber", "rose", "violet"):
        accent = base["accent"]
    widgets = _clip_list(payload.get("widgets", base["widgets"]), WORKSPACE_WIDGETS, 16) or list(base["widgets"])
    order = _clip_list(payload.get("widget_order", widgets), WORKSPACE_WIDGETS, 16) or list(widgets)
    hidden = _clip_list(payload.get("widget_hidden", []), WORKSPACE_WIDGETS, 16)
    sizes = payload.get("widget_sizes") if isinstance(payload.get("widget_sizes"), dict) else {}
    clean_sizes = {}
    for key, value in sizes.items():
        if key in WORKSPACE_WIDGETS and value in ("small", "medium", "large"):
            clean_sizes[key] = value
    notifications = payload.get("notifications") if isinstance(payload.get("notifications"), dict) else base["notifications"]
    filters = payload.get("saved_filters") if isinstance(payload.get("saved_filters"), dict) else {}
    clean_filters = {}
    for key, value in list(filters.items())[:16]:
        if isinstance(key, str) and _WORKSPACE_PREF_ID.fullmatch(key) and isinstance(value, (str, int, float, bool)):
            clean_filters[key] = value
        elif isinstance(key, str) and _WORKSPACE_PREF_ID.fullmatch(key) and isinstance(value, list):
            clean_filters[key] = _clip_list(value, limit=16)
    return {
        "user_id": user_id,
        "environment": env,
        "name": name[:48],
        "workspace": workspace[:60],
        "theme": theme,
        "density": density,
        "accent": accent,
        "lang": lang,
        "landing": landing,
        "mode": mode,
        "favorites": _clip_list(payload.get("favorites", []), limit=32),
        "favorite_services": _clip_list(payload.get("favorite_services", []), limit=32),
        "favorite_actions": _clip_list(payload.get("favorite_actions", []), limit=16),
        "recent_systems": _clip_list(payload.get("recent_systems", []), limit=16),
        "widgets": widgets,
        "widget_order": order,
        "widget_hidden": hidden,
        "widget_sizes": clean_sizes,
        "saved_filters": clean_filters,
        "notifications": {
            "in_app": bool(notifications.get("in_app", True)),
            "critical_only": bool(notifications.get("critical_only", False)),
        },
        "learning_opt_in": payload.get("learning_opt_in") is True,
        "reduced_motion": payload.get("reduced_motion") is True,
    }


def workspace_migrate_local_preferences(local_payload, *, user_id, environment, existing=None):
    """Migrate browser-local preferences onto the authenticated user only."""
    if existing:
        return workspace_preference_validate(existing, user_id=user_id, environment=environment)
    source = local_payload if isinstance(local_payload, dict) else {}
    # Drop any client-supplied identity so one browser cannot write another user's row.
    cleaned = {k: v for k, v in source.items() if k not in ("user_id", "environment", "owner", "username")}
    return workspace_preference_validate(cleaned, user_id=user_id, environment=environment)
