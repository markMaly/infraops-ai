"""Honest integration catalog. Unsupported adapters are listed as unavailable."""

INTEGRATION_CATALOG = {
    "jira": {"display_name": "Jira", "adapter_available": True, "credential_types": ("api_token", "username_password"), "capabilities": ("history_read", "issue_search", "issue_create", "comment", "transition")},
    "ssh": {"display_name": "SSH", "adapter_available": True, "credential_types": ("ssh_private_key", "username_password"), "capabilities": ("connect", "host_key_verify", "read_only_probe")},
    "docker": {"display_name": "Docker", "adapter_available": True, "credential_types": (), "capabilities": ("inspect", "logs_read")},
    "grafana": {"display_name": "Grafana", "adapter_available": True, "credential_types": ("api_token", "bearer_token"), "capabilities": ("observe", "alerts_read")},
    "prometheus": {"display_name": "Prometheus", "adapter_available": True, "credential_types": ("bearer_token",), "capabilities": ("observe",)},
    "alertmanager": {"display_name": "Alertmanager", "adapter_available": False, "credential_types": (), "capabilities": ()},
    "mikrotik": {"display_name": "MikroTik", "adapter_available": True, "credential_types": ("username_password",), "capabilities": ("observe",)},
    "qnap": {"display_name": "QNAP", "adapter_available": True, "credential_types": ("username_password",), "capabilities": ("observe",)},
    "technitium": {"display_name": "Technitium DNS", "adapter_available": True, "credential_types": ("api_token",), "capabilities": ("observe", "dns_probe")},
    "fibaro": {"display_name": "Fibaro", "adapter_available": True, "credential_types": ("username_password",), "capabilities": ("observe",)},
    "plex": {"display_name": "Plex", "adapter_available": True, "credential_types": ("api_token",), "capabilities": ("observe",)},
    "starlink": {"display_name": "Starlink", "adapter_available": False, "credential_types": (), "capabilities": ()},
    "http": {"display_name": "HTTP/HTTPS", "adapter_available": True, "credential_types": ("bearer_token", "username_password"), "capabilities": ("observe",)},
    "webhook": {"display_name": "Webhooks", "adapter_available": True, "credential_types": ("webhook_secret",), "capabilities": ("receive",)},
    "smtp": {"display_name": "SMTP", "adapter_available": False, "credential_types": (), "capabilities": ()},
    "ai_provider": {"display_name": "AI providers", "adapter_available": True, "credential_types": ("api_token", "bearer_token"), "capabilities": ("observe",)},
}


def integration_catalog_entries(query=None):
    rows = []
    needle = (query or "").strip().lower()
    for key, spec in INTEGRATION_CATALOG.items():
        hay = (key + " " + spec["display_name"]).lower()
        if needle and needle not in hay:
            continue
        rows.append({
            "id": key,
            "display_name": spec["display_name"],
            "integration_type": key,
            "adapter_available": spec["adapter_available"],
            "supported": spec["adapter_available"],
            "credential_types": list(spec["credential_types"]),
            "capabilities": list(spec["capabilities"]),
            "unsupported_reason": None if spec["adapter_available"] else "no_working_adapter",
        })
    return rows


def integration_catalog_require_adapter(integration_type):
    spec = INTEGRATION_CATALOG.get(integration_type)
    if not spec or not spec["adapter_available"]:
        raise ValueError("unsupported_integration")
    return spec
