"""Contextual action catalog derived from supported component capabilities."""

ACTION_CAPABILITIES = {
    "docker": (
        ("show_logs", "Show container logs", "read", "low"),
        ("inspect_container", "Inspect container", "read", "low"),
        ("diagnose_health", "Diagnose container health", "read", "low"),
        ("restart_container", "Restart container", "write", "medium"),
        ("verify_recovery", "Verify recovery", "read", "low"),
    ),
    "qnap": (
        ("check_storage", "Check storage", "read", "low"),
        ("inspect_raid", "Inspect RAID health", "read", "low"),
        ("check_disk", "Check disk status", "read", "low"),
        ("capacity_forecast", "Show capacity forecast", "read", "low"),
    ),
    "mikrotik": (
        ("check_connectivity", "Check connectivity", "read", "low"),
        ("inspect_wan", "Inspect WAN status", "read", "low"),
        ("diagnose_routing", "Diagnose routing", "read", "low"),
        ("inspect_failover", "Inspect failover state", "read", "low"),
    ),
    "technitium": (
        ("test_dns", "Test DNS resolution", "read", "low"),
        ("inspect_upstream", "Inspect upstream health", "read", "low"),
        ("diagnose_dns", "Diagnose DNS failures", "read", "low"),
    ),
    "starlink": (
        ("inspect_connectivity", "Inspect connectivity", "read", "low"),
        ("show_latency", "Show latency and packet loss", "read", "low"),
        ("diagnose_wan", "Diagnose WAN degradation", "read", "low"),
    ),
    "plex": (
        ("check_availability", "Check server availability", "read", "low"),
        ("inspect_health", "Inspect service health", "read", "low"),
        ("diagnose_dependencies", "Diagnose dependencies", "read", "low"),
    ),
    "fibaro": (
        ("inspect_devices", "Inspect unavailable devices", "read", "low"),
        ("diagnose_integration", "Diagnose integration failures", "read", "low"),
        ("dependent_automation", "Show dependent automation impact", "read", "low"),
    ),
    "grafana": (
        ("open_dashboard", "Open relevant dashboard", "read", "low"),
        ("related_alerts", "Show related alerts", "read", "low"),
        ("incident_timeline", "Inspect incident timeline", "read", "low"),
    ),
}

KIND_ALIASES = {
    "container": "docker",
    "docker_container": "docker",
    "nas": "qnap",
    "storage": "qnap",
    "router": "mikrotik",
    "dns": "technitium",
    "dns_server": "technitium",
    "wan": "starlink",
    "media": "plex",
    "smarthome": "fibaro",
    "monitoring": "grafana",
}


def action_catalog_kind(kind):
    raw = str(kind or "").strip().lower()
    return KIND_ALIASES.get(raw, raw)


def action_catalog_for_component(kind, *, supported=None, available=True, permissions=None, enrolled=True):
    family = action_catalog_kind(kind)
    rows = ACTION_CAPABILITIES.get(family)
    if not rows:
        return []
    supported_ids = set(supported) if isinstance(supported, (list, tuple, set)) else None
    granted = set(permissions or ())
    catalog = []
    for action_id, purpose, access, risk in rows:
        if supported_ids is not None and action_id not in supported_ids:
            continue
        write = access == "write"
        required = "recovery.execute" if write else "api.read"
        permitted = (not granted) or required in granted or (write and "api.write" in granted)
        executable = bool(available and enrolled and permitted and not write)
        catalog.append({
            "id": action_id,
            "purpose": purpose,
            "target_kind": family,
            "access": access,
            "available": bool(available and enrolled),
            "required_permissions": [required],
            "expected_impact": "observe" if not write else "restart_target_only",
            "risk": risk,
            "preconditions": ["component_enrolled"] + (["approval_required"] if write else []),
            "verification": "independent_health_probe" if write else "read_only_observation",
            "rollback": "not_applicable" if not write else "manual_or_enrolled_rollback",
            "one_click": executable,
            "state_changing": write,
            "executable": executable,
            "frontend_authorization_trusted": False,
        })
    return catalog
