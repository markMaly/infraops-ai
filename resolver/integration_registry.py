"""Build connection checks from trusted administrator-managed enrollment, not UI input."""
from .integration_checks import ConnectionChecks
from .integration_http_adapters import basic_probe, token_probe
from .integration_ssh_adapter import ssh_probe
from .jira_sync import jira_probe

def build_connection_checks(service, enrollment):
    adapters = {}
    for item in enrollment:
        kind, device = item["integration"], item["device"]
        identity = (kind, device)
        if identity in adapters:
            raise ValueError("Duplicate probe enrollment")
        if kind in ("fibaro", "mikrotik"):
            adapter = basic_probe(kind, item["endpoint"], item.get("ca_file"))
        elif kind in ("technitium", "cloudflare"):
            adapter = token_probe(kind, item["endpoint"], item.get("ca_file"))
        elif kind == "ssh":
            adapter = ssh_probe(item["endpoint"], item["known_hosts_file"])
        elif kind == "jira":
            adapter = jira_probe(item["endpoint"], item["project"])
        elif kind == "qnap":
            # No verified QTS/QuTS hero authentication contract yet.
            # Do not mistake an anonymous health response for authentication.
            continue
        else:
            raise ValueError("Unknown integration enrollment")
        adapters[identity] = adapter
    return ConnectionChecks(service, adapters)
