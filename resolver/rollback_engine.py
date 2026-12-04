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
    try:
        if not isinstance(accepted_adapters,dict) or accepted_adapters.get(target)!=adapter_version:
            return "blocked"
        if stop() is not False or store is None or checks.get("rollback_ready") is not True:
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
    def apply():
        baseline=authenticated()
        if stop() is not False or canonical_state(read_state())!=baseline.before:
            return False
        return compare_and_apply(json.loads(baseline.before),json.loads(baseline.expected_after)) is True
    def verify():
        if canonical_state(read_state())!=authenticated().expected_after:
            return None
        return independent_health()
    def rollback():
        baseline=authenticated()
        if stop() is not False:
            return False
        return guarded_rollback(baseline,target,adapter_version,read_state,compare_and_restore,stop) in ("rolled_back","already_restored")
    def verify_rollback():
        return canonical_state(read_state())==authenticated().before and restored_health() is True
    return execute_repair_transaction(database,dispatch_id,mode,{"kind":"write","rollback_tested":True},checks,apply,verify,rollback,verify_rollback,stop,snapshot_store=store,snapshot=snapshot)
