"""Agent-side durable target reservations and bounded dependency coordination.

Reservations are intentionally not leases: an ambiguous write cannot become safe
merely because time elapsed. Executor authorization and audit remain independent.
"""
import sqlite3
import time
import re
from contextlib import closing

def recovery_target(kind,alias):
    if kind not in ("service","docker","network","maintenance") or not isinstance(alias,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}",alias):
        raise ValueError("Invalid repair target")
    return kind+":"+alias

def recovery_reservation_schema(db):
    db.execute("CREATE TABLE IF NOT EXISTS recovery_reservations (target TEXT PRIMARY KEY,incident TEXT NOT NULL,generation INTEGER NOT NULL,dispatch TEXT UNIQUE NOT NULL,created REAL NOT NULL,state TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS recovery_reservation_history (seq INTEGER PRIMARY KEY,target TEXT,incident TEXT,generation INTEGER,dispatch TEXT,state TEXT,observed REAL)")

def reserve_recovery_target(database,target,incident,generation,dispatch,now=None,*,plan_advance=None):
    if not isinstance(target,str) or not re.fullmatch(r"(?:service|docker|network|maintenance):[A-Za-z0-9_.-]{1,128}",target) or not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch) or not isinstance(incident,str) or not incident or len(incident)>256 or type(generation) is not int or generation<1:
        raise ValueError("Invalid recovery reservation")
    now=time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        recovery_reservation_schema(db)
        # Revalidate the actual case in the same transaction before reservation.
        case=db.execute("SELECT generation,phase,grafana FROM resolver_cases WHERE id=?",(incident,)).fetchone()
        if case!=(generation,"resolving","firing"):
            return "case_changed"
        row=db.execute("SELECT incident,generation,dispatch,state FROM recovery_reservations WHERE target=?",(target,)).fetchone()
        if row:
            return "quarantined" if row[3]=="quarantined" else "busy"
        if db.execute("SELECT 1 FROM recovery_reservation_history WHERE dispatch=?",(dispatch,)).fetchone():
            return "duplicate"
        if plan_advance is not None:
            if not callable(plan_advance):
                raise ValueError("Invalid plan transition callback")
            db.execute("SAVEPOINT reservation_plan")
            if plan_advance(db,incident,generation,"reserve") is not True:
                db.execute("ROLLBACK TO reservation_plan")
                db.execute("RELEASE reservation_plan")
                return "plan_conflict"
            db.execute("RELEASE reservation_plan")
        db.execute("INSERT INTO recovery_reservations VALUES (?,?,?,?,?,'claimed')",(target,incident,generation,dispatch,now))
        db.execute("INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,?,?)",(target,incident,generation,dispatch,"claimed",now))
    return "claimed"

def settle_recovery_reservation(db,incident,generation,phase,now):
    # Called inside the same transaction that updates the resolver case.
    recovery_reservation_schema(db)
    if phase not in ("resolved","escalated","verification_review"):
        return
    rows=db.execute("SELECT target,dispatch,state FROM recovery_reservations WHERE incident=? AND generation=?",(incident,generation)).fetchall()
    for target,dispatch,state in rows:
        if state=="quarantined":
            continue
        next_state="quarantined"
        if phase in ("resolved","verification_review"):
            proof=db.execute("SELECT 1 FROM resolver_outcomes WHERE incident=? AND generation=? AND outcome='verified_repair' AND operation=?",(incident,generation,dispatch)).fetchone()
            if proof:
                next_state="awaiting_executor_ack"
        if state==next_state:
            continue
        db.execute("INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,?,?)",(target,incident,generation,dispatch,next_state,now))
        db.execute("UPDATE recovery_reservations SET state=? WHERE target=? AND dispatch=?",(next_state,target,dispatch))

def quarantine_orphaned_reservations(db,now):
    recovery_reservation_schema(db)
    rows=db.execute("SELECT r.target,r.incident,r.generation,r.dispatch FROM recovery_reservations r LEFT JOIN resolver_cases c ON c.id=r.incident AND c.generation=r.generation WHERE r.state!='quarantined' AND NOT (r.state='awaiting_executor_ack' AND COALESCE(c.phase,'')='resolved') AND (c.id IS NULL OR c.phase IN ('escalated','resolved','observing','resolving','diagnosing','planning'))").fetchall()
    for target,incident,generation,dispatch in rows:
        db.execute("UPDATE recovery_reservations SET state='quarantined' WHERE target=? AND dispatch=?",(target,dispatch))
        db.execute("INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,?,?)",(target,incident,generation,dispatch,"quarantined",now))

def dependency_hold(case,candidates,now):
    if case.get("phase")!="resolving" or case.get("operation") or case.get("attempts") or case.get("grafana")!="firing":
        return 0
    if not any(p.get("phase") in ("dispatching","verifying","awaiting_approval","resolving") and p.get("grafana")=="firing" for p in candidates):
        return 0
    return min(30,max(0,180-max(0,now-case["started"])))


def acknowledge_recovery_reservation(db,target,incident,generation,dispatch,now):
    """Called only after trusted executor RPC confirms durable ledger commit."""
    row=db.execute("SELECT state FROM recovery_reservations WHERE target=? AND incident=? AND generation=? AND dispatch=?",(target,incident,generation,dispatch)).fetchone()
    if row!=("awaiting_executor_ack",):
        return False
    proof=db.execute("""SELECT 1 FROM resolver_outcomes o JOIN resolver_episodes e
      ON e.incident=o.incident AND e.generation=o.generation
      JOIN resolver_cases c ON c.id=o.incident AND c.generation=o.generation
      WHERE o.incident=? AND o.generation=? AND o.operation=? AND o.outcome='verified_repair'
      AND e.outcome='resolved' AND c.phase='resolved'
      AND NOT EXISTS (SELECT 1 FROM resolver_outcomes x WHERE x.incident=o.incident AND x.generation=o.generation AND x.outcome IN ('escalated','observed_recovery'))""",(incident,generation,dispatch)).fetchone()
    if not proof:
        return False
    db.execute("INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,? ,?)",(target,incident,generation,dispatch,"verified",now))
    db.execute("DELETE FROM recovery_reservations WHERE target=? AND dispatch=?",(target,dispatch))
    return True
