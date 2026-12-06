"""Versioned, immutable single-target recovery plans with durable stage evidence.

The runtime and executor still own actual dispatch. A plan never grants new
write authority, accepts a model command, or automatically replays a write.
"""
import json
import re
import hashlib
import time

REPAIR_PLAN_VERSION=1
PLAN_STEPS=("precheck","reserve","dispatch","verify","review")
PLAN_KINDS=frozenset(("alloy","technitium","ubuntu","docker","network","maintenance"))

def build_repair_plan(kind,target):
    if kind not in PLAN_KINDS or not isinstance(target,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}",target):
        raise ValueError("Invalid repair plan target")
    if kind=="alloy" and target!="alloy":
        raise ValueError("Invalid legacy target")
    if kind=="docker" and target not in ("alloy","loki","cadvisor","cloudflared"):
        raise ValueError("Unsupported Docker target")
    return {"version":REPAIR_PLAN_VERSION,"kind":kind,"target":target,"steps":list(PLAN_STEPS),"max_writes":1,"authority":"none"}

def plan_encoding(plan):
    expected=build_repair_plan(plan["kind"],plan["target"])
    if plan!=expected:
        raise ValueError("Invalid plan structure")
    raw=json.dumps(expected,sort_keys=True,separators=(",",":"))
    return raw,hashlib.sha256(raw.encode()).hexdigest()

def repair_plan_schema(db):
    db.execute("CREATE TABLE IF NOT EXISTS repair_plans (incident TEXT,generation INTEGER,digest TEXT NOT NULL,plan TEXT NOT NULL,stage TEXT NOT NULL,updated REAL NOT NULL,PRIMARY KEY(incident,generation))")
    db.execute("CREATE TABLE IF NOT EXISTS repair_plan_events (seq INTEGER PRIMARY KEY,incident TEXT,generation INTEGER,stage TEXT,observed REAL,detail TEXT)")

def ensure_repair_plan(db,incident,generation,plan,now=None):
    raw,digest=plan_encoding(plan)
    now=time.time() if now is None else now
    repair_plan_schema(db)
    row=db.execute("SELECT digest,plan,stage FROM repair_plans WHERE incident=? AND generation=?",(incident,generation)).fetchone()
    if row:
        if row[:2]!=(digest,raw):
            return "conflict"
        return row[2]
    db.execute("INSERT INTO repair_plans VALUES (?,?,?,?,?,?)",(incident,generation,digest,raw,"precheck",now))
    db.execute("INSERT INTO repair_plan_events(incident,generation,stage,observed,detail) VALUES (?,?,?,?,?)",(incident,generation,"precheck",now,"plan_created"))
    return "precheck"

def advance_repair_plan(db,incident,generation,stage,now=None):
    repair_plan_schema(db)
    now=time.time() if now is None else now
    row=db.execute("SELECT stage FROM repair_plans WHERE incident=? AND generation=?",(incident,generation)).fetchone()
    if not row:
        return False
    current=row[0]
    if current==stage:
        return True
    transitions={"precheck":{"reserve","review","halted"},"reserve":{"dispatch","halted"},"dispatch":{"verify","halted"},"verify":{"review","halted"},"review":{"completed","halted"}}
    if stage not in transitions.get(current,set()):
        return False
    if stage in ("review","completed"):
        # A spontaneous recovery must never masquerade as an executed repair.
        outcome=db.execute("SELECT outcome,operation FROM resolver_outcomes WHERE incident=? AND generation=?",(incident,generation)).fetchall()
        kinds={o for o,op in outcome}
        operations={op for o,op in outcome if op is not None}
        if 'escalated' in kinds or len(operations)>1 or {'verified_repair','observed_recovery'}<=kinds:
            return False
        observed=bool(outcome) and kinds=={'observed_recovery'} and not operations
        verified=any(o=='verified_repair' and op for o,op in outcome) and 'observed_recovery' not in kinds
        if current=='precheck' and not observed:
            return False
        if current=='verify' and not verified:
            return False
        if current=='review' and not (observed or verified):
            return False
    db.execute("UPDATE repair_plans SET stage=?,updated=? WHERE incident=? AND generation=?",(stage,now,incident,generation))
    db.execute("INSERT INTO repair_plan_events(incident,generation,stage,observed,detail) VALUES (?,?,?,?,?)",(incident,generation,stage,now,"stage_transition"))
    return True

def repair_plan_transition(db,incident,generation,phase,now=None):
    """Project runtime transitions; blocked order is rejected before case mutation."""
    repair_plan_schema(db)
    row=db.execute("SELECT stage FROM repair_plans WHERE incident=? AND generation=?",(incident,generation)).fetchone()
    if not row:
        return True
    current=row[0]
    if phase=="dispatching":
        return current=="reserve" and advance_repair_plan(db,incident,generation,"dispatch",now)
    if phase in ("verifying","awaiting_approval"):
        if current=="precheck":
            # Health-only checks with no dispatched operation are not a write stage.
            return True
        return advance_repair_plan(db,incident,generation,"verify",now)
    if phase=="verification_review":
        # Spontaneous recovery still proves observed_recovery before review.
        if current=="precheck":
            return advance_repair_plan(db,incident,generation,"review",now)
        if current!="verify":
            return False
        # Write-path: phase CAS precedes verified_repair insert. Allow empty
        # outcomes, but reject ambiguous or conflicting proof that already exists.
        outcome=db.execute("SELECT outcome,operation FROM resolver_outcomes WHERE incident=? AND generation=?",(incident,generation)).fetchall()
        if outcome:
            kinds={o for o,_ in outcome}
            operations={op for o,op in outcome if op is not None}
            if 'escalated' in kinds or len(operations)>1 or {'verified_repair','observed_recovery'}<=kinds:
                return False
            if kinds=={'observed_recovery'}:
                return False
        now=time.time() if now is None else now
        db.execute("UPDATE repair_plans SET stage=?,updated=? WHERE incident=? AND generation=?",("review",now,incident,generation))
        db.execute("INSERT INTO repair_plan_events(incident,generation,stage,observed,detail) VALUES (?,?,?,?,?)",(incident,generation,"review",now,"phase_before_verified_proof"))
        return True
    if phase=="resolved":
        return advance_repair_plan(db,incident,generation,"completed",now)
    if phase=="escalated":
        return current in ("completed","halted") or advance_repair_plan(db,incident,generation,"halted",now)
    if phase in ("planning","resolving") and current in ("dispatch","verify"):
        # A dispatched operation is not replayed within the same plan.
        return False
    return current not in ("completed","halted")

def halt_interrupted_plans(db,now=None):
    repair_plan_schema(db)
    rows=db.execute("SELECT p.incident,p.generation FROM repair_plans p LEFT JOIN resolver_cases c ON c.id=p.incident AND c.generation=p.generation WHERE p.stage NOT IN ('completed','halted') AND (c.id IS NULL OR c.phase='escalated')").fetchall()
    for incident,generation in rows:
        advance_repair_plan(db,incident,generation,"halted",now)
