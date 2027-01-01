"""Recovery identity, enrollment digest, and target hash."""
import hashlib
import json
import re

from resolver.domain.contracts.observation_clock import finite_measurement

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")

_HASH = re.compile(r"[a-f0-9]{64}")

ACTION_IDS = {
    ("ubuntu", "start"): "linux_service_start",
    ("ubuntu", "restart"): "linux_service_restart",
    ("technitium", "start"): "technitium_service_start",
    ("technitium", "restart"): "technitium_service_restart",
    ("docker", "start"): "docker_container_start",
    ("alloy", "start"): "alloy_start",
}

def adaptive_action_id(kind, action="start"):
    return ACTION_IDS.get((kind, action), "unclassified")

def adaptive_target_hash(site, device, service=""):
    payload = json.dumps({"site": site or "", "device": device or "", "service": service or ""}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()

def adaptive_enrollment_digest(kind, device, service, enrollment_revision):
    payload = json.dumps(
        {"kind": kind or "", "device": device or "", "service": service or "", "revision": enrollment_revision or ""},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode()).hexdigest()

def adaptive_canonical_site(site):
    return str(site or "legacy")[:64].casefold()


def adaptive_recovery_identity(site, kind, device, service, action="start", enrollment=None):
    """Canonical recovery identity. Dispatch ids are never stable target identity."""
    site = adaptive_canonical_site(site)
    kind = str(kind or "ubuntu")[:32].casefold()
    device = str(device or "")[:128].casefold()
    service = str(service or device or "")[:128].casefold()
    record_kind = "alloy" if kind in ("alloy",) or (kind == "docker" and device == "alloy") else kind
    enrolled_action = "start" if record_kind in ("docker", "alloy") else (action if action in ("start", "restart") else "start")
    action_id = adaptive_action_id(record_kind if record_kind != "service" else "ubuntu", enrolled_action)
    revision_payload = {
        "kind": record_kind,
        "device": device,
        "service": service,
        "action": action_id,
        "site": site,
    }
    if isinstance(enrollment, dict):
        revision_payload["enrollment"] = {
            key: enrollment.get(key)
            for key in sorted(enrollment)
            if key not in ("dispatch", "dispatch_id", "operation", "password", "token", "secret")
        }
    enrollment_revision = hashlib.sha256(json.dumps(revision_payload, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()
    target_identity = "%s:%s:%s" % (site, device, service)
    return {
        "site": site,
        "kind": record_kind,
        "device": device,
        "service": service,
        "action": enrolled_action,
        "action_id": action_id,
        "target_identity": target_identity,
        "enrollment_revision": enrollment_revision,
        "target_hash": adaptive_target_hash(site, device, service),
        "enrollment_digest": adaptive_enrollment_digest(record_kind, device, service, enrollment_revision),
        "legacy_unmapped": False,
    }

def adaptive_legacy_recovery_identity(site, kind, device):
    """Historical recording format used service=device and a kind/device revision."""
    record_kind = str(kind or "ubuntu")
    device = str(device or "")
    revision = hashlib.sha256(json.dumps({"kind": record_kind, "device": device}, sort_keys=True).encode()).hexdigest()
    return {
        "site": str(site or "legacy"),
        "kind": record_kind,
        "device": device,
        "service": device,
        "action_id": adaptive_action_id("alloy" if record_kind == "alloy" else "ubuntu" if record_kind in ("ubuntu", "service") else record_kind, "start"),
        "enrollment_revision": revision,
        "target_hash": adaptive_target_hash(site or "legacy", device, device),
        "enrollment_digest": adaptive_enrollment_digest(record_kind, device, device, revision),
        "legacy": True,
    }

def adaptive_identity_from_case(case, target):
    labels = {}
    try:
        event = case.get("event") if isinstance(case, dict) else None
        labels = (json.loads(event) if isinstance(event, str) else event or {}).get("labels") or {}
    except (TypeError, ValueError, AttributeError):
        labels = {}
    target = target if isinstance(target, dict) else {}
    site = labels.get("site") or labels.get("location") or labels.get("locality") or "legacy"
    kind = target.get("kind") or "ubuntu"
    device = target.get("device") or target.get("service") or "unknown"
    service = target.get("unit") or target.get("service") or device
    action = "restart" if target.get("restart") else "start"
    enrollment = target.get("enrollment") if isinstance(target.get("enrollment"), dict) else None
    return adaptive_recovery_identity(site, kind, device, service, action, enrollment)
