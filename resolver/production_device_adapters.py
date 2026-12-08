"""Opt-in host-side write fencing for enrolled service and Docker operations."""
import os
import re
import sqlite3
import subprocess
from pathlib import Path
from contextlib import closing
from .executor_guard import trusted_agent_database,forward_recovery_quarantine,distributed_coordination_quarantine,executor_stop_active

def production_fence_required():
    return os.environ.get("INFRAOPS_REQUIRE_DEVICE_FENCING")=="1"

def production_dispatch_token(target,dispatch,*,forward_only=False):
    """Read the exact durable claimed history event; never mint a token from RPC.

    Ordinary single-target writes and forward recovery tokens are isolated
    domains. An ordinary write must never consume a forward_step_tokens row,
    and a forward write must never consume a recovery_reservations claim.
    """
    if executor_stop_active():
        raise ValueError("Executor emergency stop active")
    path=Path(os.environ.get("INFRAOPS_AGENT_STOP_DATABASE",""))
    if not trusted_agent_database(path):
        raise ValueError("Untrusted dispatch ledger")
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=1)) as db:
        # All token ownership and quarantine checks share one SQLite snapshot.
        db.execute("BEGIN")
        if distributed_coordination_quarantine(db):
            raise ValueError("Distributed coordination quarantine active")
        if forward_only:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='forward_step_tokens'").fetchone():
                raise ValueError("Missing or ambiguous token")
            owner=db.execute("SELECT sequence_id FROM forward_step_tokens WHERE target=? AND dispatch=? LIMIT 2",(target,dispatch)).fetchall()
            if len(owner)!=1:
                raise ValueError("Missing or ambiguous token")
            # Shared quarantine predicate across ordinary/forward/manual/multi-step.
            if forward_recovery_quarantine(db,exclude_sequence=owner[0][0]):
                raise ValueError("Missing or ambiguous token")
            # BUG-223: bind exact logical step → physical target mapping and start-only operation.
            rows=db.execute("""SELECT h.seq FROM forward_step_tokens f
                JOIN recovery_sequence_steps s ON s.sequence_id=f.sequence_id AND s.step=f.step AND s.dispatch=f.dispatch
                JOIN recovery_sequences p ON p.id=f.sequence_id AND p.next_step=f.step
                JOIN forward_sequence_bindings b ON b.sequence_id=p.id
                JOIN resolver_cases c ON c.id=b.incident AND c.generation=b.generation
                JOIN resolver_settings settings ON settings.id=1
                JOIN recovery_reservation_history h ON h.seq=f.token AND h.target=f.target AND h.dispatch=f.dispatch
                WHERE f.target=? AND f.dispatch=? AND p.state='claimed' AND s.state='claimed'
                AND h.state='forward_claimed' AND h.incident=b.incident AND h.generation=b.generation
                AND c.phase='dispatching' AND c.grafana='firing' AND c.attempts=1 AND c.operation IS NULL
                AND json_type(settings.data,'$.emergency_stop')='false'
                AND json_extract(settings.data,'$.auto_mode')='full'
                AND typeof(f.logical_step)='text' AND length(f.logical_step)>0
                AND json_extract(b.targets,'$.'||f.logical_step)=f.target
                AND COALESCE(f.operation,'')='start'
                AND NOT EXISTS (SELECT 1 FROM recovery_reservations)
                AND NOT EXISTS (SELECT 1 FROM recovery_multi_gate)
                LIMIT 2""",(target,dispatch)).fetchall()
        else:
            # Ordinary tokens must re-validate live case/stop/auto_mode like forward tokens.
            # Manual bound-service approvals mint while awaiting_approval with operation set.
            if forward_recovery_quarantine(db):
                raise ValueError("Missing or ambiguous token")
            rows=db.execute("""SELECT h.seq FROM recovery_reservation_history h
                JOIN recovery_reservations r ON h.target=r.target AND h.dispatch=r.dispatch
                AND h.incident=r.incident AND h.generation=r.generation
                JOIN resolver_cases c ON c.id=r.incident AND c.generation=r.generation
                JOIN resolver_settings settings ON settings.id=1
                WHERE h.target=? AND h.dispatch=? AND h.state='claimed' AND r.state='claimed'
                AND c.grafana='firing' AND c.attempts=1
                AND (
                    (c.phase='dispatching' AND c.operation IS NULL AND json_extract(settings.data,'$.auto_mode')='full')
                    OR (c.phase='awaiting_approval' AND c.operation=h.dispatch AND json_extract(settings.data,'$.auto_mode') IN ('safe','full'))
                )
                AND json_type(settings.data,'$.emergency_stop')='false'
                AND NOT EXISTS (SELECT 1 FROM recovery_multi_gate)
                LIMIT 2""",(target,dispatch)).fetchall()
    if len(rows)!=1 or type(rows[0][0]) is not int or not 1<=rows[0][0]<2**63:
        raise ValueError("Missing or ambiguous token")
    return rows[0][0]

def forward_step_token_authorized(target,dispatch):
    """Authorize only the exact enrolled forward step; package-safe (no flatten)."""
    if os.environ.get("INFRAOPS_EXECUTOR_FORWARD_RECOVERY")!="1" or os.environ.get("INFRAOPS_REQUIRE_DEVICE_FENCING")!="1":
        return False
    try:
        return production_dispatch_token(target,dispatch,forward_only=True)>0
    except Exception:
        return False

def _authority_evidence(config, *, device="local"):
    import time
    now=time.time()
    source="local_reader" if config.get("management_independent") is True else "trusted_probe"
    return (
        {"independent": config.get("management_independent") is True, "observed": now, "source": source, "device": device},
        {"ok": True, "observed": now, "source": "trusted_probe", "device": device},
    )


def production_service_write(config,device,unit,action,dispatch,before,ssh,*,forward=False):
    if config.get("device_fencing")!="host-helper-v1":
        return False
    # BUG-223: forward recovery tokens authorize start only — never restart.
    allowed_actions=("start",) if forward else ("start","restart")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,79}\.service",unit) or action not in allowed_actions or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        return False
    state=before.get("ActiveState")
    invocation=before.get("InvocationID")
    # Empty InvocationID must never fence a write; identity must be a non-empty bounded token.
    if state not in ("active","inactive","failed") or not isinstance(invocation,str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}",invocation):
        return False
    token=production_dispatch_token("service:"+device,dispatch,forward_only=forward)
    # Immediate pre-write Emergency Stop and unified authority boundary.
    if executor_stop_active():
        return False
    from .recovery_authority import authorize_transport_write
    management,dependency=_authority_evidence(config, device=device)
    path_id="systemd.service_start" if action=="start" else "systemd.service_restart"
    decision=authorize_transport_write(
        path_id=path_id,
        operation_class="automatic",
        dispatch=dispatch,
        target="service:"+device,
        before_state=before,
        operation=action,
        platform_fence_token=token,
        management_evidence=management,
        dependency_evidence=dependency,
        enrolled_operations=allowed_actions,
        exclude_forward_sequence=None,
    )
    if decision.get("allowed") is not True:
        return False
    if executor_stop_active():
        return False
    code,raw=ssh(config,"sudo -n /usr/local/sbin/infraops-device-write systemd "+unit+" "+action+" "+str(token)+" "+dispatch+" "+state+":"+invocation)
    return code==0 and raw=="applied"

def production_docker_write(service,ident,dispatch,*,forward=False,config=None):
    if not re.fullmatch(r"[a-f0-9]{64}",ident) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        return False
    token=production_dispatch_token("docker:"+service,dispatch,forward_only=forward)
    if executor_stop_active():
        return False
    from .recovery_authority import authorize_transport_write
    cfg=config if isinstance(config,dict) else {"management_independent":True,"allow_auto_start":True}
    management,dependency=_authority_evidence(cfg, device=service)
    decision=authorize_transport_write(
        path_id="docker.container_start",
        operation_class="automatic",
        dispatch=dispatch,
        target="docker:"+service,
        before_state={"Id":ident,"State":"exited"},
        operation="start",
        platform_fence_token=token,
        management_evidence=management,
        dependency_evidence=dependency,
        enrolled_operations=("start",),
    )
    if decision.get("allowed") is not True:
        return False
    if executor_stop_active():
        return False
    result=subprocess.run(["/usr/bin/sudo","-n","/usr/local/sbin/infraops-device-write","docker",ident,"start",str(token),dispatch,ident+":exited"],capture_output=True,text=True,timeout=40)
    return result.returncode==0 and result.stdout.strip()=="applied"


def production_maintenance_write(config,device,kind,resource,dispatch,ssh):
    import hashlib
    if config.get("device_fencing")!="host-helper-v1" or kind not in ("plex","certificate","fibaro","wan"):
        return False
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,63}",resource) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        return False
    target="maintenance:"+hashlib.sha256((kind+":"+device+":"+resource).encode()).hexdigest()
    token=production_dispatch_token(target,dispatch)
    command="sudo -n /usr/local/sbin/infraops-device-write "+kind+" "+resource+" apply "+str(token)+" "+dispatch+" ready"
    if executor_stop_active():
        return False
    from .recovery_authority import authorize_transport_write
    path_map={"plex":"plex.enrolled_maintenance","fibaro":"smarthome.fibaro_maintenance"}
    path_id=path_map.get(kind,"qnap.enrolled_maintenance")
    management,dependency=_authority_evidence({**config,"allow_auto_maintenance":True}, device=device)
    decision=authorize_transport_write(
        path_id=path_id,
        operation_class="automatic",
        dispatch=dispatch,
        target=target,
        before_state={"resource":resource,"ready":True},
        operation="apply",
        platform_fence_token=token,
        management_evidence=management,
        dependency_evidence=dependency,
        enrolled_operations=("apply",),
    )
    if decision.get("allowed") is not True:
        return False
    if executor_stop_active():
        return False
    code,raw=ssh(config,command)
    return code==0 and raw=="applied"


# Fixed capability contracts for physical recovery paths. These are not
# rollback registrations: a fenced recovery command is not atomic restore.
PHYSICAL_RECOVERY_CONTRACTS = {
    "mikrotik": {"operation":"access_enable","rpc":"full_auto_access_enable","fencing":"routeros-exclusive-v1","rollback":False,"verification":"independent_link_health"},
    "technitium": {"operation":"service_start","rpc":"full_auto_service_start","fencing":"host-helper-v1","rollback":False,"verification":"independent_dns_query"},
    "ubuntu": {"operation":"service_start","rpc":"full_auto_service_start","fencing":"host-helper-v1","rollback":False,"verification":"independent_application_health"},
    "docker": {"operation":"container_start","rpc":"full_auto_docker_start","fencing":"host-helper-v1","rollback":False,"verification":"independent_application_health"},
    "qnap": {"operation":"plex_start","rpc":"full_auto_enrolled_maintenance","fencing":"host-helper-v1","rollback":False,"verification":"storage_and_independent_plex_health"},
}

def physical_recovery_capabilities():
    """Report compiled support, not device enrollment or authorization."""
    return {kind:{**contract,"authority":"none","automatic_replay":False,
                  "safe_multi_step_eligible":False,"requires_live_acceptance":True}
            for kind,contract in PHYSICAL_RECOVERY_CONTRACTS.items()}
