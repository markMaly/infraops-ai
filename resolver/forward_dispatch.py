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
        handler=full_auto_service_dispatch
    elif kind=="docker" and set(q)=={"_ui","target","dispatch_id","expected_id"}:
        request={"_ui":"full_auto_docker_start","service":alias,"dispatch_id":dispatch,"expected_id":q["expected_id"]}
        handler=full_auto_docker_dispatch
    else:
        return {"status":"blocked"}
    if not forward_step_authorized(target,dispatch):
        return {"status":"blocked"}
    return handler(request,forward=True)
