"""Explicitly enrolled forward-step executor bridge.

Uses existing durable executor claims and host helper fencing. No generic
command, restart or direct legacy write path is exposed.
"""
import os
import re
from .production_device_adapters import production_dispatch_token
from .full_auto_service import full_auto_service_dispatch
from .full_auto_docker import full_auto_docker_dispatch

def forward_step_authorized(target,dispatch):
    if os.environ.get("INFRAOPS_EXECUTOR_FORWARD_RECOVERY")!="1" or os.environ.get("INFRAOPS_REQUIRE_DEVICE_FENCING")!="1":
        return False
    try:
        # The token reader additionally enforces current case, policy, step
        # identity and exclusive ownership in the shared agent database.
        return production_dispatch_token(target,dispatch,forward_only=True)>0
    except Exception:
        return False

def production_forward_step_dispatch(q):
    if not isinstance(q,dict) or q.get("_ui")!="forward_recovery_step":
        return {"status":"blocked"}
    target,dispatch=q.get("target"),q.get("dispatch_id")
    if not isinstance(target,str) or not re.fullmatch(r"(?:service|docker):[A-Za-z0-9_.-]{1,64}",target) or not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        return {"status":"blocked"}
    kind,alias=target.split(":",1)
    if kind=="service" and set(q)=={"_ui","target","dispatch_id","expected_unit"}:
        request={"_ui":"full_auto_service_start","device":alias,"dispatch_id":dispatch,"expected_unit":q["expected_unit"]}
        if production_forward_readiness({"_ui":"forward_recovery_readiness","target":target,"expected_unit":q["expected_unit"]})!={"status":"ready","authority":"none"}:
            return {"status":"blocked"}
        handler=full_auto_service_dispatch
    elif kind=="docker" and set(q)=={"_ui","target","dispatch_id","expected_id"}:
        if production_forward_docker_readiness({"_ui":"forward_recovery_readiness","target":target,"expected_id":q["expected_id"]})!={"status":"ready","authority":"none"}:
            return {"status":"blocked"}
        request={"_ui":"full_auto_docker_start","service":alias,"dispatch_id":dispatch,"expected_id":q["expected_id"]}
        handler=full_auto_docker_dispatch
    else:
        return {"status":"blocked"}
    if not forward_step_authorized(target,dispatch):
        return {"status":"blocked"}
    return handler(request,forward=True)

def production_forward_readiness(q):
    """Read-only readiness, not acceptance or permission to write."""
    if isinstance(q,dict) and set(q)=={"_ui","target","expected_id"}:
        return production_forward_docker_readiness(q)
    if not isinstance(q,dict) or set(q)!={"_ui","target","expected_unit"} or q["_ui"]!="forward_recovery_readiness":
        return {"status":"blocked"}
    target=q["target"]
    if not isinstance(target,str) or not re.fullmatch(r"service:[A-Za-z0-9_.-]{1,64}",target):
        return {"status":"blocked"}
    try:
        if os.environ.get("INFRAOPS_EXECUTOR_FORWARD_RECOVERY")!="1" or os.environ.get("INFRAOPS_REQUIRE_DEVICE_FENCING")!="1" or os.environ.get("INFRAOPS_EXECUTOR_FULL_AUTO_SERVICE")!="1" or executor_stop_active():
            return {"status":"blocked"}
        alias=target.split(":",1)[1]
        # Explicit operator opt-in after physical acceptance; no discovery grants it.
        if alias not in os.environ.get("INFRAOPS_FORWARD_ACCEPTED_SERVICES","").split(","):
            return {"status":"blocked"}
        config=enrolled_devices().get(alias)
        if not isinstance(config,dict) or config.get("type")!="ssh" or config.get("device_fencing")!="host-helper-v1" or config.get("allow_auto_start") is not True or config.get("independent_health_enrolled") is not True or config.get("management_independent") is not True:
            return {"status":"blocked"}
        if enrolled_unit(config)!=q["expected_unit"]:
            return {"status":"blocked"}
        return {"status":"ready","authority":"none"}
    except Exception:
        return {"status":"blocked"}


def production_forward_docker_readiness(q):
    """Fixed monitoring scope and exact container identity; read-only."""
    if not isinstance(q,dict) or set(q)!={"_ui","target","expected_id"} or q["_ui"]!="forward_recovery_readiness":
        return {"status":"blocked"}
    target,ident=q["target"],q["expected_id"]
    if target not in ("docker:prometheus","docker:grafana","docker:loki","docker:alloy") or not isinstance(ident,str) or not re.fullmatch(r"[a-f0-9]{64}",ident):
        return {"status":"blocked"}
    alias=target.split(":",1)[1]
    try:
        if executor_stop_active() or any(os.environ.get(flag)!="1" for flag in ("INFRAOPS_EXECUTOR_FORWARD_RECOVERY","INFRAOPS_REQUIRE_DEVICE_FENCING","INFRAOPS_EXECUTOR_FULL_AUTO_DOCKER")):
            return {"status":"blocked"}
        if any(alias not in os.environ.get(flag,"").split(",") for flag in ("INFRAOPS_FORWARD_ACCEPTED_DOCKER","INFRAOPS_EXECUTOR_DOCKER_SERVICES")):
            return {"status":"blocked"}
        current=monitoring_container(alias)
        if current.get("service")!=alias or current.get("id")!=ident:
            return {"status":"blocked"}
        if (current.get("running"),current.get("status")) not in ((True,"running"),(False,"exited")):
            return {"status":"blocked"}
        return {"status":"ready","authority":"none"}
    except Exception:
        return {"status":"blocked"}
