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
