"""Durable forward-only recovery sequence for service availability.

Unlike configuration transactions, successful service starts are not undone.
Every step requires an enrolled writer and independent verification. A crash
after claiming a step is ambiguous and never permits a second write.
"""
import hashlib
import json
import sqlite3
import time
from contextlib import closing
from .recovery_scenarios import recovery_scenario
from .recovery_orchestration import recovery_reservation_schema

def sequence_schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS recovery_sequences (
        id TEXT PRIMARY KEY, contract TEXT NOT NULL, state TEXT NOT NULL,
        next_step INTEGER NOT NULL, updated REAL NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS recovery_sequence_steps (
        sequence_id TEXT NOT NULL, step INTEGER NOT NULL, dispatch TEXT NOT NULL UNIQUE,
        state TEXT NOT NULL, updated REAL NOT NULL, PRIMARY KEY(sequence_id,step))""")
    db.execute("""CREATE TABLE IF NOT EXISTS forward_step_tokens (
        dispatch TEXT PRIMARY KEY, target TEXT NOT NULL, token INTEGER NOT NULL UNIQUE,
        sequence_id TEXT NOT NULL, step INTEGER NOT NULL, logical_step TEXT, operation TEXT)""")
    cols={r[1] for r in db.execute("PRAGMA table_info(forward_step_tokens)")}
    if "logical_step" not in cols:
        db.execute("ALTER TABLE forward_step_tokens ADD COLUMN logical_step TEXT")
    if "operation" not in cols:
        db.execute("ALTER TABLE forward_step_tokens ADD COLUMN operation TEXT")


def ensure_peer_observed_healthy_ledger(db, sequence_id, steps, adapters, clock, observations=None):
    """Fill observed_healthy rows for healthy peers skipped by peer selection (BUG-203 finalize).

    AUD-014: prefer pre-collected observations so callers avoid network I/O under a write lock.
    """
    stamp = clock()
    for i, step in enumerate(steps):
        existing = db.execute(
            "SELECT state FROM recovery_sequence_steps WHERE sequence_id=? AND step=?",
            (sequence_id, i),
        ).fetchone()
        if existing is not None:
            if existing[0] not in ("verified", "observed_healthy"):
                return False
            continue
        # AUD-042 / AUD-014: never perform network observe under a write lock.
        # Callers must pre-collect observations; missing targets fail closed.
        if observations is None or step["target"] not in observations:
            return False
        obs = observations[step["target"]]
        if obs != "healthy":
            return False
        dispatch = hashlib.sha256((sequence_id + ":" + str(i)).encode()).hexdigest()
        db.execute(
            "INSERT INTO recovery_sequence_steps VALUES (?,?,?,?,?)",
            (sequence_id, i, dispatch, "observed_healthy", stamp),
        )
    return True

def forward_case_current(db,incident,generation,*,write=True):
    """BUG-225: separate write admission from read-only terminal verification.

    New physical writes require dispatching+firing ownership. Terminal verify may
    continue after the source alert resolves, but never authorizes another write.
    """
    row=db.execute("SELECT generation,phase,grafana,attempts,operation FROM resolver_cases WHERE id=?",(incident,)).fetchone()
    settings=db.execute("SELECT data FROM resolver_settings WHERE id=1").fetchone()
    policy=json.loads(settings[0]) if settings else {}
    if policy.get("emergency_stop") is not False:
        return False
    if write:
        return row==(generation,"dispatching","firing",1,None) and policy.get("auto_mode")=="full"
    # Read-only terminal/finalize: generation-bound, no new operation minting.
    if not row or row[0]!=generation or row[3]!=1:
        return False
    if row[1]=="dispatching" and row[4] is None:
        return True
    if row[1] in ("verifying","verification_review","review_running") and isinstance(row[4],str):
        return True
    return False


def forward_recovery_tick(database,sequence_id,name,adapters,admission,clock=time.time,*,physical_targets=None,incident=None,generation=None):
    """Advance at most one fixed step; callbacks belong to trusted executor code.

    This engine does not grant authorization or enroll physical devices.
    An adapter must supply observe(), start(dispatch), verify(after) and an
    acceptance callback. A separate executor must enforce global exclusion.
    """
    import re
    if not isinstance(sequence_id,str) or not re.fullmatch(r"[a-f0-9]{64}",sequence_id):
        raise ValueError("Invalid sequence identity")
    contract=recovery_scenario(name)
    steps=contract["steps"]
    peer_selection=contract.get("peer_selection") is True
    if not isinstance(adapters,dict) or set(adapters)!={s["target"] for s in steps}:
        return "blocked"
    for step in steps:
        adapter=adapters[step["target"]]
        if not isinstance(adapter,dict) or set(adapter)!={"observe","start","verify","accepted"} or not all(callable(v) for v in adapter.values()):
            return "blocked"
    if physical_targets is not None:
        if not isinstance(incident,str) or not 1<=len(incident)<=256 or type(generation) is not int or generation<1:
            return "blocked"
        if not isinstance(physical_targets,dict) or set(physical_targets)!=set(adapters) or any(not isinstance(v,str) for v in physical_targets.values()) or len(set(physical_targets.values()))!=len(adapters):
            return "blocked"
        physical_targets=dict(physical_targets)
        for step in steps:
            target=physical_targets[step["target"]]
            prefix="service:" if step["kind"]=="technitium" else "docker:"
            if not isinstance(target,str) or not re.fullmatch(prefix+r"[A-Za-z0-9_.-]{1,128}",target):
                return "blocked"
    def allowed(required_targets=None):
        try:
            if physical_targets is not None:
                with closing(sqlite3.connect(database,timeout=1)) as db:
                    if not forward_case_current(db,incident,generation):
                        return False
            if admission() is not True:
                return False
            # BUG-203: peer selection admits only the selected peer adapter, not full redundancy.
            needed=required_targets if required_targets is not None else ([s["target"] for s in steps] if not peer_selection else None)
            if needed is None:
                return True
            return all(adapters[t]["accepted"]() is True for t in needed)
        except Exception:
            return False
    if not allowed(None if peer_selection else [s["target"] for s in steps]):
        return "blocked"
    digest=contract["contract_sha256"]
    binding=json.dumps(physical_targets,sort_keys=True,separators=(",",":")) if physical_targets is not None else None
    with closing(sqlite3.connect(database,timeout=5)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        sequence_schema(db)
        db.execute("CREATE TABLE IF NOT EXISTS forward_sequence_bindings (sequence_id TEXT PRIMARY KEY,incident TEXT NOT NULL,generation INTEGER NOT NULL,targets TEXT NOT NULL, UNIQUE(incident,generation))")
        db.execute("""CREATE TABLE IF NOT EXISTS forward_peer_selection (
            sequence_id TEXT PRIMARY KEY, selected_order TEXT NOT NULL, updated REAL NOT NULL)""")
        if physical_targets is not None:
            if not forward_case_current(db,incident,generation):
                return "blocked"
            existing=db.execute("SELECT incident,generation,targets FROM forward_sequence_bindings WHERE sequence_id=?",(sequence_id,)).fetchone()
            if existing is not None and existing!=(incident,generation,binding):
                return "identity_conflict"
            if db.execute("SELECT 1 FROM forward_sequence_bindings WHERE incident=? AND generation=? AND sequence_id<>?",(incident,generation,sequence_id)).fetchone():
                return "identity_conflict"
        row=db.execute("SELECT contract,state,next_step FROM recovery_sequences WHERE id=?",(sequence_id,)).fetchone()
        # A durable unresolved sequence owns the whole forward-recovery domain.
        # Neither timeout nor a new incident can steal its reservation.
        # Include blocked-after-physical-claim so quarantine cannot be bypassed.
        from .executor_guard import forward_recovery_quarantine
        if forward_recovery_quarantine(db,exclude_sequence=sequence_id):
            return "busy"
        if row is None:
            # Shared agent ledger: reserve against both single-target and
            # transactional multi-step repairs before creating a sequence.
            tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            for table in ("recovery_reservations","recovery_multi_gate"):
                if table in tables and db.execute("SELECT 1 FROM "+table+" LIMIT 1").fetchone():
                    return "busy"
            db.execute("INSERT INTO recovery_sequences VALUES (?,?,'pending',0,?)",(sequence_id,digest,clock()))
            if physical_targets is not None:
                db.execute("INSERT INTO forward_sequence_bindings VALUES (?,?,?,?)",(sequence_id,incident,generation,binding))
            row=(digest,"pending",0)
        elif physical_targets is not None and existing is None:
            return "identity_conflict"
        elif physical_targets is None and db.execute("SELECT 1 FROM forward_sequence_bindings WHERE sequence_id=?",(sequence_id,)).fetchone():
            return "identity_conflict"
        if row[0]!=digest:
            return "identity_conflict"
        if row[1]!="pending":
            return row[1]
        index=row[2]
        if not 0<=index<=len(steps):
            return "blocked"
        if index==len(steps):
            return "degraded" if peer_selection else "blocked"
    # BUG-203: with peer_selection, pick next recoverable peer independently of fixed cursor.
    if peer_selection:
        observations={}
        accepted_map={}
        for candidate in steps:
            target=candidate["target"]
            try:
                observations[target]=adapters[target]["observe"]()
            except Exception:
                observations[target]=None
            try:
                accepted_map[target]=adapters[target]["accepted"]() is True
            except Exception:
                accepted_map[target]=False
        from .recovery_scenarios import select_recoverable_dns_peers
        selection=select_recoverable_dns_peers(observations,accepted_map)
        with closing(sqlite3.connect(database,timeout=5)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS forward_peer_selection (
                sequence_id TEXT PRIMARY KEY, selected_order TEXT NOT NULL, updated REAL NOT NULL)""")
            db.execute(
                "INSERT INTO forward_peer_selection VALUES (?,?,?) ON CONFLICT(sequence_id) DO UPDATE SET selected_order=excluded.selected_order,updated=excluded.updated",
                (sequence_id,json.dumps(selection["selected_order"]),clock()),
            )
            if db.execute("SELECT contract,state FROM recovery_sequences WHERE id=?",(sequence_id,)).fetchone() != (digest,"pending"):
                db.rollback()
                return "busy"
            # Protect surviving healthy DNS — never stop them to compensate.
            if selection["redundancy_complete"]:
                if not ensure_peer_observed_healthy_ledger(db, sequence_id, steps, adapters, clock, observations=observations):
                    return "waiting_evidence"
                if physical_targets is not None:
                    db.execute("UPDATE recovery_sequences SET state='terminal_review',next_step=?,updated=? WHERE id=? AND state='pending'",(len(steps),clock(),sequence_id))
                    return "terminal_review"
                db.execute("UPDATE recovery_sequences SET state='completed',next_step=?,updated=? WHERE id=? AND state='pending'",(len(steps),clock(),sequence_id))
                return "completed"
            if not selection["selected_order"]:
                if selection["healthy"] and selection["unreachable"]:
                    db.execute("UPDATE recovery_sequences SET state='degraded',next_step=?,updated=? WHERE id=? AND state='pending'",(len(steps),clock(),sequence_id))
                    return "degraded"
                return "waiting_evidence"
        # Choose any enrolled recoverable peer not already finalized for this incident.
        # AUD-015: observed_healthy peers that fail again may be re-selected only when no
        # physical token exists for that step. Verified writes never replay.
        finished=set()
        recurrent=set()
        with closing(sqlite3.connect(database,timeout=5)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            for step_i, step_state, step_dispatch in db.execute(
                "SELECT step,state,dispatch FROM recovery_sequence_steps WHERE sequence_id=?",
                (sequence_id,),
            ).fetchall():
                if step_state == "verified":
                    finished.add(step_i)
                    continue
                if step_state == "observed_healthy":
                    target_name = steps[step_i]["target"]
                    current = observations.get(target_name)
                    if current == "healthy":
                        finished.add(step_i)
                    elif current == "stopped" and accepted_map.get(target_name) is True:
                        token = db.execute(
                            "SELECT 1 FROM forward_step_tokens WHERE sequence_id=? AND step=? LIMIT 1",
                            (sequence_id, step_i),
                        ).fetchone()
                        if token:
                            finished.add(step_i)  # physical claim exists — no replay
                        else:
                            recurrent.add(step_i)
                            # Drop stale observed_healthy so a new claim can be written.
                            db.execute(
                                "DELETE FROM recovery_sequence_steps WHERE sequence_id=? AND step=? AND state='observed_healthy' AND dispatch=?",
                                (sequence_id, step_i, step_dispatch),
                            )
                    else:
                        finished.add(step_i)
        pick=None
        for name in selection["selected_order"]:
            for i,candidate in enumerate(steps):
                if candidate["target"]==name and i not in finished:
                    pick=i
                    break
            if pick is not None:
                break
        if pick is None:
            # All recoverable peers processed; remaining unreachable → degraded only when
            # no recurrent unfinished physical claim remains.
            with closing(sqlite3.connect(database,timeout=5)) as db,db:
                if recurrent:
                    db.execute(
                        "UPDATE recovery_sequences SET state='uncertain',next_step=?,updated=? WHERE id=? AND state='pending'",
                        (len(steps), clock(), sequence_id),
                    )
                    return "uncertain"
                db.execute("UPDATE recovery_sequences SET state='degraded',next_step=?,updated=? WHERE id=? AND state='pending'",(len(steps),clock(),sequence_id))
            return "degraded"
        index=pick
    elif not 0<=index<len(steps):
        return "blocked"
    # Check all preceding dependencies again; a past successful step is not
    # a guarantee that its service is still available.
    step=steps[index]
    adapter=adapters[step["target"]]
    try:
        for dependency in step["depends_on"]:
            if adapters[dependency]["observe"]()!="healthy":
                return "waiting_dependency"
        observation=adapter["observe"]()
        if observation not in ("healthy","stopped"):
            return "waiting_evidence"
        if not allowed([step["target"]] if peer_selection else [s["target"] for s in steps]):
            return "blocked"
    except Exception:
        return "waiting_evidence"
    # Peer selection may jump next_step to a later index; CAS against stored cursor.
    stored_index=index
    with closing(sqlite3.connect(database,timeout=5)) as db:
        stored=db.execute("SELECT next_step FROM recovery_sequences WHERE id=?",(sequence_id,)).fetchone()
        if stored:
            stored_index=stored[0]
    dispatch=hashlib.sha256((sequence_id+":"+str(index)).encode()).hexdigest()
    with closing(sqlite3.connect(database,timeout=5)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        row=db.execute("SELECT contract,state,next_step FROM recovery_sequences WHERE id=?",(sequence_id,)).fetchone()
        from .executor_guard import forward_recovery_quarantine
        if forward_recovery_quarantine(db,exclude_sequence=sequence_id):
            return "busy"
        # Peer-selection may claim any unfinished peer index while pending.
        if peer_selection:
            if row is None or row[0]!=digest or row[1]!="pending":
                return "busy"
            if db.execute("SELECT 1 FROM recovery_sequence_steps WHERE sequence_id=? AND step=?",(sequence_id,index)).fetchone():
                return "busy"
            db.execute("UPDATE recovery_sequences SET next_step=? WHERE id=? AND state='pending'",(index,sequence_id))
        elif row!=(digest,"pending",index):
            return "busy"
        db.execute("INSERT INTO recovery_sequence_steps VALUES (?,?,?,?,?)",(sequence_id,index,dispatch,"claimed",clock()))
        if physical_targets is not None and observation=="stopped":
            if not forward_case_current(db,incident,generation):
                db.rollback()
                return "blocked"
            recovery_reservation_schema(db)
            if db.execute("SELECT 1 FROM recovery_reservations LIMIT 1").fetchone() or db.execute("SELECT 1 FROM recovery_multi_gate LIMIT 1").fetchone():
                db.rollback()
                return "busy"
            target=physical_targets[step["target"]]
            token=db.execute("INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,?,?)",(target,incident,generation,dispatch,"forward_claimed",clock())).lastrowid
            db.execute(
                "INSERT INTO forward_step_tokens(dispatch,target,token,sequence_id,step,logical_step,operation) VALUES (?,?,?,?,?,?,?)",
                (dispatch,target,token,sequence_id,index,step["target"],"start"),
            )
        db.execute("UPDATE recovery_sequences SET state='claimed',updated=? WHERE id=?",(clock(),sequence_id))
    # No retry or automatic undo after this durable boundary.
    status="uncertain"
    try:
        gate_targets=[step["target"]] if peer_selection else [s["target"] for s in steps]
        if not allowed(gate_targets):
            status="blocked"
        elif any(adapters[d]["observe"]()!="healthy" for d in step["depends_on"]):
            status="blocked"
        elif adapter["observe"]()!=observation or not allowed(gate_targets):
            status="blocked"
        elif observation=="healthy":
            status="observed_healthy"
        else:
            before=clock()
            if adapter["start"](dispatch) is True and adapter["verify"](before) is True:
                status="verified"
    except Exception:
        pass
    # AUD-014: collect peer observations outside the write lock.
    post_obs={}
    post_acc={}
    if peer_selection and status in ("verified","observed_healthy"):
        for candidate in steps:
            try:
                post_obs[candidate["target"]]=adapters[candidate["target"]]["observe"]()
                post_acc[candidate["target"]]=adapters[candidate["target"]]["accepted"]() is True
            except Exception:
                post_obs[candidate["target"]]=None
                post_acc[candidate["target"]]=False
    with closing(sqlite3.connect(database,timeout=5)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        changed=db.execute("UPDATE recovery_sequence_steps SET state=?,updated=? WHERE sequence_id=? AND step=? AND state='claimed'",(status,clock(),sequence_id,index)).rowcount
        if changed!=1:
            return "uncertain"
        if status in ("verified","observed_healthy"):
            next_step=index+1
            if peer_selection:
                # Separate peer availability from full redundancy restoration.
                remaining_recoverable=False
                unreachable_remain=False
                remaining_indexes=[]
                for j,candidate in enumerate(steps):
                    if j==index:
                        continue  # just recovered / observed healthy
                    obs=post_obs.get(candidate["target"])
                    acc=post_acc.get(candidate["target"]) is True
                    if obs is None:
                        unreachable_remain=True
                        continue
                    # RES-004: healthy peers count regardless of write-acceptance flicker.
                    if obs=="healthy":
                        continue
                    if obs=="stopped" and acc:
                        remaining_recoverable=True
                        remaining_indexes.append(j)
                    else:
                        unreachable_remain=True
                if remaining_recoverable:
                    state="pending"
                    # Earliest unfinished recoverable peer (may be before current index).
                    next_step=min(remaining_indexes) if remaining_indexes else 0
                elif unreachable_remain:
                    state="degraded"
                    next_step=len(steps)
                else:
                    if not ensure_peer_observed_healthy_ledger(db, sequence_id, steps, adapters, clock, observations=post_obs):
                        state="pending"
                        next_step=0
                    else:
                        state=("terminal_review" if physical_targets is not None else "completed")
                        next_step=len(steps)
            else:
                state=("terminal_review" if physical_targets is not None else "completed") if next_step==len(steps) else "pending"
        else:
            next_step=index
            # BUG-201: blocked-after-physical-claim must keep the write domain
            # quarantined. Promote to uncertain until verified reconciliation.
            has_claims=db.execute("SELECT 1 FROM forward_step_tokens WHERE sequence_id=? LIMIT 1",(sequence_id,)).fetchone()
            if status=="blocked" and has_claims:
                state="uncertain"
                db.execute("""CREATE TABLE IF NOT EXISTS forward_reconciliation (
                    sequence_id TEXT PRIMARY KEY,incident TEXT NOT NULL,generation INTEGER NOT NULL,
                    previous_state TEXT NOT NULL,disposition TEXT NOT NULL,observed REAL NOT NULL)""")
                prior=db.execute("SELECT disposition FROM forward_reconciliation WHERE sequence_id=?",(sequence_id,)).fetchone()
                if prior is None:
                    incident_id=incident if physical_targets is not None else ""
                    generation_id=generation if physical_targets is not None else 0
                    if physical_targets is not None:
                        binding_row=db.execute("SELECT incident,generation FROM forward_sequence_bindings WHERE sequence_id=?",(sequence_id,)).fetchone()
                        if binding_row:
                            incident_id,generation_id=binding_row
                    db.execute(
                        "INSERT INTO forward_reconciliation VALUES (?,?,?,?,?,?)",
                        (sequence_id,incident_id,generation_id,"claimed","operator_review",clock()),
                    )
                elif prior[0]!="operator_released" and prior[0]!="operator_review":
                    db.execute(
                        "UPDATE forward_reconciliation SET disposition='operator_review',previous_state=?,observed=? WHERE sequence_id=? AND disposition<>'operator_released'",
                        ("claimed",clock(),sequence_id),
                    )
            else:
                state=status
        cas_index=index if peer_selection else stored_index
        if peer_selection:
            # After peer jump, sequence next_step was set to claimed index before claim.
            if db.execute("UPDATE recovery_sequences SET state=?,next_step=?,updated=? WHERE id=? AND state='claimed'",(state,next_step,clock(),sequence_id)).rowcount!=1:
                db.rollback()
                return "uncertain"
        elif db.execute("UPDATE recovery_sequences SET state=?,next_step=?,updated=? WHERE id=? AND state='claimed' AND next_step=?",(state,next_step,clock(),sequence_id,cas_index)).rowcount!=1:
            db.rollback()
            return "uncertain"
    return state


def forward_terminal_evidence(database,sequence,incident,generation,contract,physical,observe,admission,clock=time.time):
    """Persist fresh all-target evidence; keep the write gate until ACKs settle."""
    import math
    with closing(sqlite3.connect(database,timeout=5)) as db:
        row=db.execute("SELECT contract,state,next_step FROM recovery_sequences WHERE id=?",(sequence,)).fetchone()
        binding=db.execute("SELECT incident,generation,targets FROM forward_sequence_bindings WHERE sequence_id=?",(sequence,)).fetchone()
        steps=db.execute("""SELECT s.step,s.dispatch,s.state,s.updated,f.target
            FROM recovery_sequence_steps s LEFT JOIN forward_step_tokens f ON f.dispatch=s.dispatch
            WHERE s.sequence_id=? ORDER BY s.step""",(sequence,)).fetchall()
    if row!=(contract,"terminal_review",len(physical)) or binding!=(incident,generation,json.dumps(physical,sort_keys=True,separators=(",",":"))):
        return None
    if len(steps)!=len(physical) or any(s[0]!=i or s[2] not in ("verified","observed_healthy") or (s[2]=="verified" and s[4] not in physical.values()) or (s[2]=="observed_healthy" and s[4] is not None) for i,s in enumerate(steps)):
        return None
    if not all(type(s[3]) in (int,float) and math.isfinite(s[3]) for s in steps):
        return None
    if admission() is not True:
        return None
    started=clock()
    if started<max(s[3] for s in steps):
        return None
    if any(observe(name)!="healthy" for name in physical):
        return None
    stamp=clock()
    if not math.isfinite(stamp) or not 0<=stamp-started<=120 or admission() is not True:
        return None
    with closing(sqlite3.connect(database,timeout=5)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        if not forward_case_current(db,incident,generation,write=False):
            return None
        if db.execute("SELECT contract,state,next_step FROM recovery_sequences WHERE id=?",(sequence,)).fetchone()!=row:
            return None
        if db.execute("SELECT incident,generation,targets FROM forward_sequence_bindings WHERE sequence_id=?",(sequence,)).fetchone()!=binding:
            return None
        current=db.execute("""SELECT s.step,s.dispatch,s.state,s.updated,f.target
            FROM recovery_sequence_steps s LEFT JOIN forward_step_tokens f ON f.dispatch=s.dispatch
            WHERE s.sequence_id=? ORDER BY s.step""",(sequence,)).fetchall()
        if current!=steps:
            return None
        db.execute("""CREATE TABLE IF NOT EXISTS forward_terminal_proofs (
            sequence_id TEXT PRIMARY KEY,contract TEXT NOT NULL,observed REAL NOT NULL,targets TEXT NOT NULL)""")
        db.execute("INSERT INTO forward_terminal_proofs VALUES (?,?,?,?) ON CONFLICT(sequence_id) DO UPDATE SET observed=excluded.observed",(sequence,contract,stamp,binding[2]))
    return [(s[1],s[4]) for s in steps if s[2]=="verified"]


def forward_finalize(database,sequence,incident,generation,contract,physical,observe,admission,ack,clock=time.time):
    """Finalize only after exact executor ACKs and a second fresh health check.

    ACK is a ledger-only operation, safe to query again after a lost response.
    Physical starts are never replayed. Keep the sequence gate on any failure.
    """
    operations=forward_terminal_evidence(database,sequence,incident,generation,contract,physical,observe,admission,clock)
    if operations is None:
        return "waiting_health"
    for dispatch,target in operations:
        if admission() is not True:
            return "waiting_ack"
        if ack(target,dispatch)!={"status":"application_verified","target":target,"dispatch_id":dispatch}:
            return "waiting_ack"
    confirmed=forward_terminal_evidence(database,sequence,incident,generation,contract,physical,observe,admission,clock)
    if confirmed is None or confirmed!=operations:
        return "waiting_health"
    with closing(sqlite3.connect(database,timeout=5)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        if not forward_case_current(db,incident,generation,write=False):
            return "case_changed"
        row=db.execute("SELECT contract,state,next_step FROM recovery_sequences WHERE id=?",(sequence,)).fetchone()
        if row!=(contract,"terminal_review",len(physical)):
            return "case_changed"
        proof=db.execute("SELECT observed,targets FROM forward_terminal_proofs WHERE sequence_id=? AND contract=?",(sequence,contract)).fetchone()
        if not proof or proof[1]!=json.dumps(physical,sort_keys=True,separators=(",",":")) or not 0<=clock()-proof[0]<=120:
            return "waiting_health"
        current=db.execute("""SELECT s.dispatch,f.target FROM recovery_sequence_steps s
            JOIN forward_step_tokens f ON f.dispatch=s.dispatch AND f.sequence_id=s.sequence_id AND f.step=s.step
            WHERE s.sequence_id=? AND s.state='verified' ORDER BY s.step""",(sequence,)).fetchall()
        if current!=operations:
            return "case_changed"
        db.execute("""CREATE TABLE IF NOT EXISTS forward_finalizations (
            sequence_id TEXT PRIMARY KEY,incident TEXT NOT NULL,generation INTEGER NOT NULL,
            contract TEXT NOT NULL,evidence TEXT NOT NULL,created REAL NOT NULL)""")
        evidence={"sequence":sequence,"contract_sha256":contract,"independent_health":True,
                  "observed":proof[0],"operations":[{"dispatch_id":d,"target":t,"status":"application_verified"} for d,t in operations],
                  "causal_attribution":False}
        db.execute("INSERT INTO forward_finalizations VALUES (?,?,?,?,?,?)",(sequence,incident,generation,contract,json.dumps(evidence,sort_keys=True),clock()))
        if db.execute("UPDATE recovery_sequences SET state='completed',updated=? WHERE id=? AND state='terminal_review'",(clock(),sequence)).rowcount!=1:
            db.rollback()
            return "case_changed"
    return "completed"


def forward_reconcile_abandoned(database,clock=time.time):
    """Classify abandoned physical sequences without performing device writes.

    A sequence without any physical claim is safe to abandon. Once a token
    exists, retain quarantine until an offline operator reconciles the device
    and executor ledgers. Never infer execution from current availability.

    BUG-202: blocked-after-physical-claim must not starve reconciliation. Those
    sequences are upgraded to uncertain and listed for operator review.
    """
    with closing(sqlite3.connect(database,timeout=5)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"recovery_sequences","forward_sequence_bindings","forward_step_tokens","resolver_cases"}<=tables:
            return []
        db.execute("""CREATE TABLE IF NOT EXISTS forward_reconciliation (
            sequence_id TEXT PRIMARY KEY,incident TEXT NOT NULL,generation INTEGER NOT NULL,
            previous_state TEXT NOT NULL,disposition TEXT NOT NULL,observed REAL NOT NULL)""")
        # Exclude already reconciled rows before LIMIT so backlog cannot starve new work.
        rows=db.execute("""SELECT s.id,s.state,s.updated,b.incident,b.generation
            FROM recovery_sequences s JOIN forward_sequence_bindings b ON b.sequence_id=s.id
            LEFT JOIN resolver_cases c ON c.id=b.incident
            LEFT JOIN forward_reconciliation r ON r.sequence_id=s.id
            WHERE (
                s.state IN ('pending','claimed','uncertain','terminal_review')
                OR (
                    s.state IN ('blocked','degraded')
                    AND EXISTS (SELECT 1 FROM forward_step_tokens f LEFT JOIN recovery_sequence_steps st ON st.sequence_id=f.sequence_id AND st.step=f.step AND st.dispatch=f.dispatch WHERE f.sequence_id=s.id AND (s.state='blocked' OR st.state IS NULL OR st.state NOT IN ('verified','observed_healthy')))
                )
            )
            AND (c.id IS NULL OR c.generation<>b.generation OR c.phase IN ('escalated','resolved','observing'))
            AND (
                r.sequence_id IS NULL
                OR (
                    s.state IN ('blocked','degraded')
                    AND r.disposition NOT IN ('operator_released','no_physical_claim')
                    AND EXISTS (SELECT 1 FROM forward_step_tokens f WHERE f.sequence_id=s.id)
                )
            )
            ORDER BY s.updated ASC, s.id ASC
            LIMIT 100""").fetchall()
        result=[]
        for sequence,state,updated,incident,generation in rows:
            claimed=db.execute("SELECT 1 FROM forward_step_tokens WHERE sequence_id=? LIMIT 1",(sequence,)).fetchone()
            # Even a claimed step with no token is not authorized to write.
            # Retain quarantine for every physical claim, including verified starts.
            disposition="operator_review" if claimed else "no_physical_claim"
            new_state="uncertain" if claimed else "blocked"
            prior=db.execute("SELECT disposition FROM forward_reconciliation WHERE sequence_id=?",(sequence,)).fetchone()
            if prior is not None:
                if prior[0] in ("operator_released","no_physical_claim"):
                    continue
                # Repair starved blocked/degraded-after-claim rows so operator release can proceed.
                if state in ("blocked", "degraded") and claimed and new_state == "uncertain":
                    changed=db.execute(
                        "UPDATE recovery_sequences SET state=?,updated=? WHERE id=? AND state=? AND updated=?",
                        (new_state,clock(),sequence,state,updated),
                    ).rowcount
                    if changed!=1:
                        continue
                    if prior[0]!="operator_review":
                        db.execute(
                            "UPDATE forward_reconciliation SET disposition='operator_review',previous_state=?,observed=? WHERE sequence_id=?",
                            (state,clock(),sequence),
                        )
                    result.append({"sequence":sequence,"incident":incident,"generation":generation,"disposition":"operator_review","automatic_replay":False,"repaired_starvation":True})
                continue
            changed=db.execute("UPDATE recovery_sequences SET state=?,updated=? WHERE id=? AND state=? AND updated=?",(new_state,clock(),sequence,state,updated)).rowcount
            if changed!=1:
                continue
            db.execute("INSERT INTO forward_reconciliation VALUES (?,?,?,?,?,?)",(sequence,incident,generation,state,disposition,clock()))
            result.append({"sequence":sequence,"incident":incident,"generation":generation,"disposition":disposition,"automatic_replay":False})
        return result
