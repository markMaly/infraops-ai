"""Build connection checks from trusted administrator-managed enrollment, not UI input."""
import json
import subprocess
import sys
from pathlib import Path

from .integration_checks import ConnectionChecks
from .integration_http_adapters import basic_probe, token_probe, qnap_probe, zyxel_nebula_probe, netatmo_probe
from .integration_ssh_adapter import ssh_probe
from .jira_sync import jira_probe

def integration_probe_source():
    embedded=globals().get("INTEGRATION_PROBE_SOURCE")
    if embedded is not None:
        return embedded
    root=Path(__file__).resolve().parent
    return "\n".join((root/name).read_text(encoding="utf-8") for name in ("integration_http_adapters.py","integration_ssh_adapter.py","jira_sync.py"))


def isolated_integration_probe(item, profile, timeout=18):
    # The child receives credentials via stdin, never argv or environment.
    # No app.py import: that file initializes the live database and workers.
    child=integration_probe_source()+"""
import sys
try:
    request=json.loads(sys.stdin.buffer.read(262145))
    item,profile=request["item"],request["profile"]
    kind=item["integration"]
    if kind in ("fibaro","mikrotik"):
        probe=basic_probe(kind,item["endpoint"],item.get("ca_file"))
    elif kind in ("technitium","cloudflare"):
        probe=token_probe(kind,item["endpoint"],item.get("ca_file"))
    elif kind=="qnap":
        probe=qnap_probe(item["endpoint"],item.get("ca_file"))
    elif kind=="zyxel_nebula":
        probe=zyxel_nebula_probe(item["endpoint"],item.get("ca_file"))
    elif kind=="netatmo":
        probe=netatmo_probe(item["endpoint"],item.get("ca_file"))
    elif kind=="ssh":
        probe=ssh_probe(item["endpoint"],item["known_hosts_file"])
    elif kind=="jira":
        probe=jira_probe(item["endpoint"],item["project"])
    else:
        raise ValueError("Unsupported probe")
    sys.exit(0 if probe(profile) is True else 1)
except Exception:
    sys.exit(1)
"""
    payload=json.dumps({"item":item,"profile":profile},allow_nan=False).encode()
    if len(payload)>262144:
        return False
    try:
        # subprocess.run kills and reaps the child on TimeoutExpired.
        result=subprocess.run([sys.executable,"-I","-B","-c",child],input=payload,
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                              timeout=timeout,check=False)
        return result.returncode==0
    except (OSError,subprocess.TimeoutExpired):
        return False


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
            adapter = qnap_probe(item["endpoint"], item.get("ca_file"))
        elif kind == "zyxel_nebula":
            adapter = zyxel_nebula_probe(item["endpoint"], item.get("ca_file"))
        elif kind == "netatmo":
            adapter = netatmo_probe(item["endpoint"], item.get("ca_file"))
        else:
            raise ValueError("Unknown integration enrollment")
        # Validate trusted enrollment above; execute only fixed read-only probes in child.
        enrolled=dict(item)
        adapters[identity] = lambda profile, enrolled=enrolled: isolated_integration_probe(enrolled,profile)
    return ConnectionChecks(service, adapters)
