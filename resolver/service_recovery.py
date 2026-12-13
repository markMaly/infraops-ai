"""Fixed service-recovery proposals for explicitly enrolled Linux/DNS hosts.

Uses existing executor manual-approval contract. Does not grant autonomous write
authority or accept arbitrary commands, service names or IP addresses from alerts.

Process (systemd) and DNS functional health are classified separately. Start
requires stopped. Active-but-unhealthy maps to process_active for policy-bound
restart only — never full_auto start while process_active.
"""
import json
import re
import ipaddress

# DNS path-down errors usable with inactive/failed unit for the start path.
DNS_UNREACHABLE_ERRORS = frozenset(
    {
        "TimeoutError",
        "ConnectionRefusedError",
        "ConnectionResetError",
        "ConnectionAbortedError",
        "OSError",
        "NetworkUnreachableError",
        "gaierror",
        "socket.timeout",
    }
)
DNS_TIMEOUT_ERRORS = frozenset({"TimeoutError", "socket.timeout"})
DNS_CONNECTION_ERRORS = DNS_UNREACHABLE_ERRORS - DNS_TIMEOUT_ERRORS


def classify_service_proposal_blockers(
    *,
    grafana,
    emergency_stop,
    observation,
    restart_indicated=False,
):
    """Exact proposal-gate blockers — never opaque 'prerequisites unavailable'."""
    blockers = []
    obs = observation if isinstance(observation, dict) else {}
    status = obs.get("status")
    if grafana != "firing":
        blockers.append(
            {
                "code": "grafana_not_firing",
                "class": "temporary",
                "category": "recovery_policy",
                "detail": f"grafana={grafana!r}; need firing before proposal",
            }
        )
    if emergency_stop is not False:
        blockers.append(
            {
                "code": "emergency_stop",
                "class": "permanent",
                "category": "recovery_policy",
                "detail": f"emergency_stop={emergency_stop!r}; proposals forbidden",
            }
        )
    if status == "stopped" or restart_indicated:
        return blockers
    # Not a start candidate and not a policy restart candidate.
    dns_health = obs.get("dns_health")
    process_status = obs.get("process_status")
    if status == "process_active" and dns_health == "unreachable":
        # Bound restart still indicated by service_recovery_restart_indicated when
        # dns_health in (unreachable, unhealthy). If we are here, restart was denied.
        blockers.append(
            {
                "code": "process_active_dns_unreachable_restart_denied",
                "class": "temporary",
                "category": "recovery_policy",
                "detail": (
                    f"process_status={process_status!r} dns_health={dns_health!r}; "
                    "start-must-be-stopped; restart not indicated"
                ),
            }
        )
    elif status == "process_active":
        blockers.append(
            {
                "code": "process_active_needs_bound_restart",
                "class": "temporary",
                "category": "recovery_policy",
                "detail": (
                    f"process_status={process_status!r} dns_health={dns_health!r}; "
                    "start forbidden while running; use policy-bound restart"
                ),
            }
        )
    else:
        blockers.append(
            {
                "code": "observation_not_stopped",
                "class": "temporary",
                "category": "capability_detect",
                "detail": (
                    f"observation.status={status!r}; need stopped "
                    f"(or process_active restart-indicated); "
                    f"process_status={process_status!r} dns_health={dns_health!r} "
                    f"unit={obs.get('unit')!r}"
                ),
            }
        )
    return blockers


def format_service_proposal_block_detail(blockers):
    if not blockers:
        return ""
    parts = [f"{b.get('code')}: {b.get('detail')}" for b in blockers if isinstance(b, dict)]
    classes = sorted({str(b.get("class") or "temporary") for b in blockers if isinstance(b, dict)})
    categories = sorted({str(b.get("category") or "unknown") for b in blockers if isinstance(b, dict)})
    return (
        "Service recovery blocked ("
        + ",".join(classes)
        + "; "
        + ",".join(categories)
        + "): "
        + "; ".join(parts)
    )


def service_recovery_enrollment(data):
    if not isinstance(data,list) or len(data)>20:
        raise ValueError("Invalid service recovery enrollment")
    result={}
    enrolled_units=set()
    for entry in data:
        if not isinstance(entry,dict) or set(entry)!={"instance","device","kind","dns_server","probe_domain","expected_address","unit"}:
            raise ValueError("Invalid service enrollment")
        instance,device,kind,dns,domain,address=(entry[k] for k in ("instance","device","kind","dns_server","probe_domain","expected_address"))
        if not isinstance(instance,str) or not re.fullmatch(r"[A-Za-z0-9_.:\[\]-]{1,128}",instance) or instance in result or not isinstance(device,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",device):
            raise ValueError("Invalid enrolled identity")
        if not isinstance(entry["unit"],str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.@:-]{0,119}\.service",entry["unit"]):
            raise ValueError("Explicit systemd service unit required")
        if kind=="technitium":
            if dns not in ("dns1","dns2") or not isinstance(domain,str) or not re.fullmatch(r"[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+",domain) or len(domain)>253:
                raise ValueError("Invalid DNS probe enrollment")
            if ipaddress.ip_address(address).version!=4:
                raise ValueError("Expected IPv4 DNS answer")
        elif kind=="ubuntu":
            if any(v!="" for v in (dns,domain,address)):
                raise ValueError("Unexpected DNS settings")
        else:
            raise ValueError("Unsupported recovery kind")
        physical=(device.lower(),entry["unit"])
        if physical in enrolled_units:
            raise ValueError("Duplicate enrolled service target")
        enrolled_units.add(physical)
        result[instance]=dict(entry)
    return result

def match_service_recovery(labels,enrollment):
    if not isinstance(labels,dict) or not isinstance(labels.get("instance"),str):
        return None
    target=enrollment.get(labels["instance"])
    if not target:
        return None
    if target["kind"]=="technitium" and labels.get("alertname")=="InfraOps Technitium stopped" and labels.get("infraops_action")=="recover_technitium":
        return target
    if target["kind"]=="ubuntu" and labels.get("alertname")=="InfraOps Linux service stopped" and labels.get("infraops_action")=="recover_linux_service":
        return target
    return None

def service_recovery_observe(target,rpc,dns_reader):
    """Observe enrolled service process state and (for Technitium) independent DNS health.

    Process and DNS are classified separately. Aggregated ``status``:
    - ``stopped``: unit inactive/failed and DNS unreachable — start path only
    - ``process_active``: unit active but independent health not proven — restart path
    - ``healthy``: unit active and independent DNS answers match enrollment
    - ``unknown``: insufficient evidence (never invents health)

    Start-must-be-stopped is enforced by callers / full_auto (failed|inactive only).
    """
    reply=rpc({"_ui":"ssh_host_status","device":target["device"]})
    if not isinstance(reply,dict) or reply.get("device")!=target["device"] or type(reply.get("exit_code")) is not int or reply["exit_code"]!=0:
        return {"status":"unknown","process_status":"unknown","dns_health":"unknown","independent_health":False}
    state=reply.get("service")
    if not isinstance(state,dict) or state.get("LoadState")!="loaded" or state.get("ActiveState") not in ("active","inactive","failed"):
        return {"status":"unknown","process_status":"unknown","dns_health":"unknown","independent_health":False}
    unit=reply.get("unit")
    if not isinstance(unit,str) or unit!=target.get("unit"):
        return {"status":"unknown","process_status":"unknown","dns_health":"unknown","independent_health":False}
    identity={"unit":unit}
    active=state["ActiveState"]=="active"
    process_status="active" if active else "stopped"
    if target["kind"]=="ubuntu":
        # Systemd state alone is not independent application health.
        return {
            "status":"process_active" if active else "stopped",
            "process_status":process_status,
            "dns_health":"not_applicable",
            "independent_health":False,
            **identity,
        }
    try:
        response=dns_reader({"server":target["dns_server"],"domain":target["probe_domain"],"type":"A","transport":"udp"})
    except Exception:
        return {"status":"unknown","process_status":process_status,"dns_health":"unknown","independent_health":False,**identity}
    if not isinstance(response,dict) or response.get("server")!=target["dns_server"]:
        return {"status":"unknown","process_status":process_status,"dns_health":"unknown","independent_health":False,**identity}
    if response.get("error"):
        err=str(response["error"])
        unreachable=(
            err in DNS_UNREACHABLE_ERRORS
            or err.endswith("TimeoutError")
        )
        dns_class="timeout" if (err in DNS_TIMEOUT_ERRORS or err.endswith("TimeoutError")) else (
            "connection" if err in DNS_CONNECTION_ERRORS else "upstream"
        )
        dns_health="unreachable" if unreachable else "unknown"
        base={"process_status":process_status,"dns_health":dns_health,"dns_error":err,"dns_error_class":dns_class,"independent_health":False,**identity}
        if not active and unreachable:
            # Start path: process down + DNS unreachable.
            return {"status":"stopped",**base}
        if active and unreachable:
            # Restart path: process up but DNS still unreachable — not startable as stopped.
            return {"status":"process_active",**base}
        return {"status":"unknown",**base}
    if not isinstance(response.get("answers"),list):
        return {"status":"unknown","process_status":process_status,"dns_health":"unknown","independent_health":False,**identity}
    answers=response["answers"]
    dns_ok=(type(response.get("rcode")) is int and response["rcode"]==0 and response.get("truncated") is False
             and bool(answers) and all(isinstance(a,str) and a==target["expected_address"] for a in answers))
    if active and dns_ok:
        return {"status":"healthy","process_status":process_status,"dns_health":"healthy","independent_health":True,**identity}
    if active and not dns_ok:
        return {"status":"process_active","process_status":process_status,"dns_health":"unhealthy","independent_health":False,**identity}
    return {"status":"unknown","process_status":process_status,"dns_health":"healthy" if dns_ok else "unhealthy","independent_health":False,**identity}


def service_recovery_restart_indicated(observation,target):
    """True when process is active but independent health failed — restart, not start."""
    if not isinstance(observation,dict) or not isinstance(target,dict):
        return False
    if target.get("kind")!="technitium":
        return False
    return (
        observation.get("status")=="process_active"
        and observation.get("process_status")=="active"
        and observation.get("independent_health") is False
        and observation.get("dns_health") in ("unreachable","unhealthy")
    )

def service_recovery_proposal(target,rpc,dispatch):
    # Existing executor validates the configured unit, permissions and before-state.
    # This route always requires manual approval.
    reply=rpc({"_ui":"propose_bound_ssh_service_restart","device":target["device"],"expected_unit":target["unit"],"dispatch_id":dispatch})
    if not isinstance(reply,dict) or reply.get("status")!="pending" or reply.get("id")!=dispatch:
        raise RuntimeError("Unexpected proposal response")
    return {"id":reply["id"],"status":"pending"}


def service_operation_matches(operation,target,operation_id,dispatch_id,unit):
    """Match the audited operation to the exact service currently observed."""
    if not isinstance(operation,dict) or not isinstance(unit,str) or unit!=target.get("unit") or not re.fullmatch(r"[A-Za-z0-9_.@:-]{1,128}",unit):
        return False
    request=operation.get("request")
    if not isinstance(request,dict) or operation.get("id")!=operation_id or request.get("selector")!=target["device"] or request.get("unit")!=unit:
        return False
    results=operation.get("results")
    verified=isinstance(results,dict) and results.get("process_verified") is True and results.get("transaction_status")=="process_verified"
    if operation.get("kind")=="automatic_service_start":
        return operation_id==dispatch_id and request.get("operation")=="Start stopped systemd service" and operation.get("approval_source")=="full_auto" and (operation.get("status")!="executed" or verified)
    return operation.get("kind")=="bound_service_restart" and operation_id==dispatch_id and request.get("operation")=="Restart systemd service" and (operation.get("status")=="pending" or (operation.get("approval_source")=="manual" and (operation.get("status")!="executed" or verified)))


def service_operation_identity(operation,target,operation_id,dispatch_id,unit):
    """Distinguish a contradictory audit from missing live identity evidence."""
    if operation is None:
        return "unavailable"
    if not isinstance(operation,dict) or not isinstance(operation.get("request"),dict):
        return "mismatch"
    audited_unit=operation["request"].get("unit")
    if not service_operation_matches(operation,target,operation_id,dispatch_id,audited_unit):
        return "mismatch"
    if unit is None:
        return "unavailable"
    return "matched" if service_operation_matches(operation,target,operation_id,dispatch_id,unit) else "mismatch"
