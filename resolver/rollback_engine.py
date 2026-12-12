"""State-bound rollback for explicitly enrolled, typed configuration adapters.

The callbacks are trusted executor code; no arbitrary commands or model input.
Only bounded, non-secret adapter projections may be supplied. The engine is not
connected to a live device until that device's adapter has passed acceptance tests.
"""
import json
import hashlib
from dataclasses import dataclass

def canonical_state(state):
    if not isinstance(state,dict) or not state:
        raise ValueError("Expected typed state projection")
    raw=json.dumps(state,sort_keys=True,separators=(",",":"),allow_nan=False)
    if len(raw.encode("utf-8"))>16384:
        raise ValueError("State projection exceeds limit")
    return raw

@dataclass(frozen=True)
class RollbackSnapshot:
    target: str
    adapter_version: str
    before: str
    expected_after: str

    @property
    def before_digest(self):
        return hashlib.sha256(self.before.encode()).hexdigest()

    @property
    def after_digest(self):
        return hashlib.sha256(self.expected_after.encode()).hexdigest()

def capture_rollback(target,adapter_version,read_state,desired_state):
    if not isinstance(target,str) or not target or len(target)>128 or not isinstance(adapter_version,str) or not adapter_version or len(adapter_version)>128:
        raise ValueError("Invalid adapter identity")
    before=canonical_state(read_state())
    after=canonical_state(desired_state)
    if set(json.loads(before))!=set(json.loads(after)):
        raise ValueError("State schema changed")
    if before==after:
        raise ValueError("No change required")
    return RollbackSnapshot(target,adapter_version,before,after)

def guarded_rollback(snapshot,target,adapter_version,read_state,compare_and_restore,stop):
    """Return explicit states; restore must atomically compare expected current state.
    Separate preflight reads alone cannot protect against concurrent device changes.
    """
    if not isinstance(snapshot,RollbackSnapshot) or snapshot.target!=target or snapshot.adapter_version!=adapter_version:
        return "identity_mismatch"
    try:
        if stop() is not False:
            return "blocked"
        current=canonical_state(read_state())
        if current==snapshot.before:
            return "already_restored"
        if current!=snapshot.expected_after:
            return "conflicting_state"
        if stop() is not False:
            return "blocked"
    except Exception:
        return "precheck_unavailable"
    try:
        restored=compare_and_restore(json.loads(snapshot.expected_after),json.loads(snapshot.before))
    except Exception:
        return "rollback_uncertain"
    if restored is not True:
        return "rollback_uncertain"
    try:
        return "rolled_back" if canonical_state(read_state())==snapshot.before else "rollback_unverified"
    except Exception:
        return "rollback_unverified"


def execute_state_bound_repair(database,dispatch_id,mode,target,adapter_version,desired_state,read_state,compare_and_apply,compare_and_restore,independent_health,restored_health,checks,store,stop,*,accepted_adapters=None):
    """Trusted adapter entrypoint: persist baseline, compare-and-apply, verify,
    and conditionally restore the same authenticated state. Both compare
    callbacks MUST be atomic against external writers. Never expose as a
    generic RPC accepting model-provided commands.
    """
    from .repair_transaction import execute_repair_transaction
    from .auto_policy import authorize_auto_write
    try:
        if not isinstance(accepted_adapters,dict) or accepted_adapters.get(target)!=adapter_version:
            return "blocked"
        initial_checks=checks() if callable(checks) else checks
        if stop() is not False or store is None or initial_checks.get("rollback_ready") is not True:
            return "blocked"
        if not all(callable(fn) for fn in (read_state,compare_and_apply,compare_and_restore,independent_health,restored_health)):
            return "blocked"
        snapshot=capture_rollback(target,adapter_version,read_state,desired_state)
    except Exception:
        return "blocked"
    def authenticated():
        loaded=store.load(dispatch_id,target,adapter_version)
        if loaded!=snapshot:
            raise ValueError("Rollback baseline changed")
        return loaded
    def admission():
        # Re-evaluate the trusted evidence at the last durable write boundary.
        current=checks() if callable(checks) else checks
        return stop() is False and authorize_auto_write(mode,{"kind":"write","rollback_tested":True},current)[0] and current.get("rollback_ready") is True
    def apply():
        baseline=authenticated()
        if not admission() or canonical_state(read_state())!=baseline.before:
            return False
        # The state read itself may block while authorization is revoked.
        if not admission():
            return False
        return compare_and_apply(json.loads(baseline.before),json.loads(baseline.expected_after)) is True
    def verify():
        if canonical_state(read_state())!=authenticated().expected_after:
            return None
        return independent_health()
    def rollback():
        baseline=authenticated()
        if not admission():
            return False
        return guarded_rollback(baseline,target,adapter_version,read_state,compare_and_restore,lambda: not admission()) in ("rolled_back","already_restored")
    def verify_rollback():
        return canonical_state(read_state())==authenticated().before and restored_health() is True
    return execute_repair_transaction(database,dispatch_id,mode,{"kind":"write","rollback_tested":True},initial_checks,apply,verify,rollback,verify_rollback,stop,snapshot_store=store,snapshot=snapshot,admission=admission)


# Production registration is deliberately empty until a specific adapter has
# passed isolated device tests. An acceptance document cannot register code.
PRODUCTION_ROLLBACK_ADAPTERS = {}

# Software-complete candidates remain unregistered. Evidence-only snapshots used
# by forward/full-auto starts are not restore contracts and must never appear
# here. Physical lab acceptance is tracked separately.
ROLLBACK_PHYSICAL_BLOCKERS = {
    "mikrotik": {"contract":"routeros-exclusive-v1","rollback_supported":False,"blocker":"RouterOS access-enable is not an atomic compare-and-restore; external admin races remain","acceptance":"isolated device crash/restore tests + root acceptance file"},
    "ubuntu_systemd": {"contract":"host-helper-v1","rollback_supported":False,"blocker":"Service start is not reversible configuration repair; stopping a recovered unit to compensate later failure is forbidden","acceptance":"N/A for start-only recovery; configuration restore needs a separate enrolled adapter"},
    "technitium": {"contract":"host-helper-v1","rollback_supported":False,"blocker":"DNS service start uses evidence snapshots only; no safe stop-to-compensate path","acceptance":"N/A for start-only recovery"},
    "docker_monitoring": {"contract":"host-helper-v1","rollback_supported":False,"blocker":"Container start evidence is not image/config restore; replacement/removal forbidden","acceptance":"N/A for start-only recovery"},
    "qnap_plex": {"contract":"host-helper-v1","rollback_supported":False,"blocker":"Helper disabled pending firmware/package acceptance; no atomic restore","acceptance":"docs/p0-maintenance-acceptance.md"},
    "cloudflare": {"contract":None,"rollback_supported":False,"blocker":"Not listed in PHYSICAL_RECOVERY_CONTRACTS; observational/cloudflared start only","acceptance":"define restore contract before registration"},
    "fibaro": {"contract":"host-helper-v1","rollback_supported":False,"blocker":"QA restart helper disabled pending firmware acceptance","acceptance":"docs/p0-maintenance-acceptance.md"},
    "wan": {"contract":"host-helper-v1","rollback_supported":False,"blocker":"RouterOS scheduling is not atomic CAS against external administrators; tested rollback must not be claimed","acceptance":"docs/p0-maintenance-acceptance.md WAN write acceptance gate"},
}

def production_rollback_acceptance(target,version,contract_sha256,*,path="/etc/infraops/rollback-acceptance.json",now=None):
    """Check root-owned, time-limited acceptance of a specific compiled contract."""
    import os
    import stat
    import re
    import math
    import time
    from pathlib import Path
    try:
        if not isinstance(contract_sha256,str) or not re.fullmatch(r"[a-f0-9]{64}",contract_sha256):
            return False
        p=Path(path)
        if not p.is_absolute() or p.resolve()!=p:
            return False
        for parent in p.parents:
            info=parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
                return False
        fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as stream:
            info=os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o077 or info.st_nlink!=1:
                return False
            raw=stream.read(32769)
        if len(raw)>32768:
            return False
        records=json.loads(raw)
        if not isinstance(records,list) or len(records)>64:
            return False
        matching=[r for r in records if isinstance(r,dict) and r.get("target")==target and r.get("version")==version]
        if len(matching)!=1:
            return False
        r=matching[0]
        if set(r)!={"target","version","contract_sha256","accepted_at","expires_at","atomic_apply_restore","independent_health","crash_tests","evidence"}:
            return False
        now=time.time() if now is None else now
        start,end=r["accepted_at"],r["expires_at"]
        return (r["contract_sha256"]==contract_sha256 and all(r[k] is True for k in ("atomic_apply_restore","independent_health","crash_tests"))
                and isinstance(r["evidence"],str) and bool(re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",r["evidence"]))
                and all(type(v) in (int,float) and math.isfinite(v) for v in (start,end,now))
                and 0<=start<=now<end and 0<end-start<=86400)
    except Exception:
        return False

def production_rollback_ready(target,version):
    """No caller-provided callback or acceptance file can enroll an adapter."""
    try:
        contract=PRODUCTION_ROLLBACK_ADAPTERS.get((target,version))
        return isinstance(contract,str) and production_rollback_acceptance(target,version,contract)
    except Exception:
        return False

def production_rollback_status():
    """Report compiled restore readiness without enabling unregistered adapters."""
    registered=[{"target":t,"version":v,"contract_sha256":c,"ready":production_rollback_ready(t,v)} for (t,v),c in sorted(PRODUCTION_ROLLBACK_ADAPTERS.items())]
    return {"registered_adapters":registered,"compiled_adapters":bool(registered),
            "production_execution_enabled":any(a["ready"] for a in registered),
            "physical_blockers":ROLLBACK_PHYSICAL_BLOCKERS,"authority":"none",
            "automatic_replay":False,"mock_adapters_registered":False}
