"""Agent-side durable target reservations and bounded dependency coordination.

Reservations are intentionally not leases: an ambiguous write cannot become safe
merely because time elapsed. Executor authorization and audit remain independent.
"""
import sqlite3
import math
import time
import re
import threading
from contextlib import closing, contextmanager
from .executor_guard import recovery_domain_conflict, forward_recovery_quarantine

# In-process serialization when OS file locks are unavailable (e.g. win32 tests).
# Production NUC agents use POSIX flock + SQLite BEGIN IMMEDIATE.
_DNS_RESERVE_THREAD_LOCK = threading.Lock()

def recovery_target(kind,alias):
    if kind not in ("service","docker","network","maintenance") or not isinstance(alias,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}",alias):
        raise ValueError("Invalid repair target")
    return kind+":"+alias

def recovery_reservation_schema(db):
    db.execute("CREATE TABLE IF NOT EXISTS recovery_multi_gate (slot INTEGER PRIMARY KEY CHECK(slot=1), plan_id TEXT NOT NULL UNIQUE, incident TEXT NOT NULL, generation INTEGER NOT NULL, created REAL NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS recovery_reservations (target TEXT PRIMARY KEY,incident TEXT NOT NULL,generation INTEGER NOT NULL,dispatch TEXT UNIQUE NOT NULL,created REAL NOT NULL,state TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS recovery_reservation_history (seq INTEGER PRIMARY KEY,target TEXT,incident TEXT,generation INTEGER,dispatch TEXT,state TEXT,observed REAL)")


def reserve_recovery_target(database,target,incident,generation,dispatch,now=None,*,plan_advance=None,staged=False):
    if not isinstance(target,str) or not re.fullmatch(r"(?:service|docker|network|maintenance):[A-Za-z0-9_.-]{1,128}",target) or not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch) or not isinstance(incident,str) or not incident or len(incident)>256 or type(generation) is not int or generation<1:
        raise ValueError("Invalid recovery reservation")
    now=time.time() if now is None else now
    if type(now) not in (int,float) or not math.isfinite(now) or now<0:
        raise ValueError("Invalid reservation timestamp")
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        recovery_reservation_schema(db)
        if forward_recovery_quarantine(db) or db.execute("SELECT 1 FROM recovery_multi_gate LIMIT 1").fetchone():
            return "busy"
        # Revalidate the actual case in the same transaction before reservation.
        case=db.execute("SELECT generation,phase,grafana FROM resolver_cases WHERE id=?",(incident,)).fetchone()
        if case!=(generation,"resolving","firing"):
            return "case_changed"
        row=db.execute("SELECT incident,generation,dispatch,state FROM recovery_reservations WHERE target=?",(target,)).fetchone()
        if row:
            return "quarantined" if row[3]=="quarantined" else "busy"
        if db.execute("SELECT 1 FROM recovery_reservations WHERE dispatch=? UNION ALL SELECT 1 FROM recovery_reservation_history WHERE dispatch=?",(dispatch,dispatch)).fetchone():
            return "duplicate"
        # A generation may own at most one target reservation. Otherwise two
        # concurrent planners could reserve different targets for one dispatch phase.
        if db.execute("SELECT 1 FROM recovery_reservations WHERE incident=? AND generation=?",(incident,generation)).fetchone():
            return "busy"
        # A global write budget also protects targets that are not represented
        # by a complete topology. Quarantine remains target-specific.
        active=db.execute("SELECT COUNT(*) FROM recovery_reservations WHERE state IN ('pre_dispatch','claimed','awaiting_executor_ack')").fetchone()[0]
        if active>=4:
            return "busy"
        # Network changes can disrupt any service management or verification path.
        # Without a verified disjoint topology, isolate network repairs globally,
        # including unresolved quarantines, in both acquisition directions.
        if target.startswith("network:"):
            if db.execute("SELECT 1 FROM recovery_reservations LIMIT 1").fetchone():
                return "busy"
        elif db.execute("SELECT 1 FROM recovery_reservations WHERE target LIKE 'network:%' LIMIT 1").fetchone():
            return "busy"
        # Equal service/container aliases are conservatively treated as the
        # same failure domain, including unresolved quarantine.
        if target.startswith(("service:","docker:")):
            alias=target.split(":",1)[1]
            if db.execute("SELECT 1 FROM recovery_reservations WHERE target IN (?,?)",("service:"+alias,"docker:"+alias)).fetchone():
                return "busy"
        try:
            if recovery_domain_conflict(db,target):
                return "busy"
        except (ValueError,TypeError,AttributeError,sqlite3.Error):
            return "topology_unavailable"
        # Do not let a burst of distinct incidents bypass the dispatch budget.
        # Include future timestamps after a backwards wall-clock adjustment.
        recent=db.execute("SELECT COUNT(*) FROM recovery_reservation_history WHERE state='claimed' AND observed>=?",(now-3600,)).fetchone()[0]
        pending=db.execute("SELECT COUNT(*) FROM recovery_reservations WHERE state='pre_dispatch'").fetchone()[0]
        if recent+pending>=12:
            return "busy"
        if plan_advance is not None:
            if not callable(plan_advance):
                raise ValueError("Invalid plan transition callback")
            db.execute("SAVEPOINT reservation_plan")
            if plan_advance(db,incident,generation,"reserve") is not True:
                db.execute("ROLLBACK TO reservation_plan")
                db.execute("RELEASE reservation_plan")
                return "plan_conflict"
            db.execute("RELEASE reservation_plan")
        state="pre_dispatch" if staged else "claimed"
        db.execute("INSERT INTO recovery_reservations VALUES (?,?,?,?,?,?)",(target,incident,generation,dispatch,now,state))
        db.execute("INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,?,?)",(target,incident,generation,dispatch,state,now))
    return "claimed"

def mark_recovery_dispatch(db,incident,generation,now):
    """Persist the write boundary in the same transaction as dispatching phase."""
    recovery_reservation_schema(db)
    rows=db.execute("SELECT target,dispatch,state FROM recovery_reservations WHERE incident=? AND generation=?",(incident,generation)).fetchall()
    if not rows:
        # Fail closed for ordinary recovery. Multi/forward may enter dispatching only
        # when their dedicated gate already owns this episode.
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_multi_gate'").fetchone() and db.execute(
            "SELECT 1 FROM recovery_multi_gate WHERE incident=? AND generation=? LIMIT 1",(incident,generation)
        ).fetchone():
            return True
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='forward_sequence_bindings'").fetchone() and db.execute(
            "SELECT 1 FROM forward_sequence_bindings WHERE incident=? AND generation=? LIMIT 1",(incident,generation)
        ).fetchone():
            return True
        return False
    if len(rows)!=1 or rows[0][2]!="pre_dispatch":
        return False
    target,dispatch,_=rows[0]
    db.execute("UPDATE recovery_reservations SET state='claimed' WHERE target=? AND dispatch=?",(target,dispatch))
    db.execute("INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,?,?)",(target,incident,generation,dispatch,"claimed",now))
    return True


def release_undispatched_reservations(db,now):
    """Only run after the old worker is dead or during exclusive startup.
    Legacy claims and any dispatch evidence are never released automatically.
    """
    recovery_reservation_schema(db)
    # Fresh installations may not have created a repair plan yet.
    if not {"repair_plans","repair_plan_events"} <= {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}:
        return 0
    rows=db.execute("""SELECT r.target,r.incident,r.generation,r.dispatch FROM recovery_reservations r
      JOIN resolver_cases c ON c.id=r.incident AND c.generation=r.generation
      JOIN repair_plans p ON p.incident=r.incident AND p.generation=r.generation
      WHERE r.state='pre_dispatch' AND c.phase='resolving' AND c.attempts=0 AND c.operation IS NULL
      AND c.attempt_at IS NULL AND p.stage='reserve'
      AND EXISTS (SELECT 1 FROM recovery_reservation_history h WHERE h.dispatch=r.dispatch
          AND h.target=r.target AND h.incident=r.incident AND h.generation=r.generation AND h.state='pre_dispatch')
      AND NOT EXISTS (SELECT 1 FROM recovery_reservation_history h WHERE h.dispatch=r.dispatch
          AND (h.state IS NOT 'pre_dispatch' OR h.target IS NOT r.target OR h.incident IS NOT r.incident OR h.generation IS NOT r.generation))
      AND NOT EXISTS (SELECT 1 FROM repair_plan_events e WHERE e.incident=r.incident AND e.generation=r.generation AND (e.stage IS NULL OR e.stage NOT IN ('precheck','reserve')))""").fetchall()
    for target,incident,generation,dispatch in rows:
        # Keep the original dispatch ID consumed; a new generation is required.
        db.execute("UPDATE resolver_cases SET phase='escalated',detail='Undispatched reservation released after worker interruption; new episode required' WHERE id=? AND generation=?",(incident,generation))
        db.execute("UPDATE resolver_episodes SET ended=COALESCE(ended,?),outcome=COALESCE(outcome,'escalated') WHERE incident=? AND generation=?",(now,incident,generation))
        db.execute("UPDATE incidents SET state='analysis_incomplete',updated=? WHERE id=?",(now,incident))
        db.execute("INSERT OR IGNORE INTO resolver_outcomes SELECT id,generation,fingerprint,'escalated',attempts,operation,detail,? FROM resolver_cases WHERE id=? AND generation=?",(now,incident,generation))
        db.execute("INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,?,?)",(target,incident,generation,dispatch,"released_undispatched",now))
        db.execute("DELETE FROM recovery_reservations WHERE target=? AND dispatch=?",(target,dispatch))
    return len(rows)


def settle_recovery_reservation(db,incident,generation,phase,now):
    # Called inside the same transaction that updates the resolver case.
    recovery_reservation_schema(db)
    if phase not in ("resolved","escalated","verification_review"):
        return
    rows=db.execute("SELECT target,dispatch,state FROM recovery_reservations WHERE incident=? AND generation=?",(incident,generation)).fetchall()
    for target,dispatch,state in rows:
        if state=="quarantined":
            continue
        if phase=="verification_review":
            # Phase CAS precedes verified_repair insert. Keep claimed until any
            # proof exists; matching proof promotes, mismatched proof quarantines.
            proofs=db.execute("SELECT operation FROM resolver_outcomes WHERE incident=? AND generation=? AND outcome='verified_repair'",(incident,generation)).fetchall()
            if not proofs:
                continue
            next_state="awaiting_executor_ack" if any(row[0]==dispatch for row in proofs) else "quarantined"
        elif phase=="resolved":
            proof=db.execute("SELECT 1 FROM resolver_outcomes WHERE incident=? AND generation=? AND outcome='verified_repair' AND operation=?",(incident,generation,dispatch)).fetchone()
            next_state="awaiting_executor_ack" if proof else "quarantined"
        else:
            # escalated / supersession: mid-write / ambiguous ownership stays quarantined.
            # Clean verified terminals must release so a new generation can reserve the
            # same target (recurrence) — not permanent quarantine after success.
            if state in ("awaiting_executor_ack", "completed", "verified"):
                db.execute(
                    "INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,?,?)",
                    (target,incident,generation,dispatch,"released_superseded",now),
                )
                db.execute("DELETE FROM recovery_reservations WHERE target=? AND dispatch=?",(target,dispatch))
                continue
            next_state="quarantined"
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
    # Do not let a failed or uncertain upstream repair authorize a downstream
    # write merely by expiring the coordination delay. Escalated firing
    # upstreams still represent an unresolved dependency.
    # Unknown upstream evidence is not a healthy dependency. Only an explicit
    # resolved signal outside an active repair phase can clear the dependency.
    if not isinstance(candidates,(list,tuple)) or any(not isinstance(p,dict) for p in candidates):
        return -1
    if not any(p.get("grafana")!="resolved" or p.get("phase") not in ("resolved","observing") for p in candidates):
        return 0
    if not all(type(v) in (int,float) and math.isfinite(v) and v>=0 for v in (now,case.get("started"))) or case["started"]>now+5:
        return -1
    remaining=180-max(0,now-case["started"])
    return min(30,remaining) if remaining>0 else -1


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
      AND NOT EXISTS (SELECT 1 FROM resolver_outcomes x WHERE x.incident=o.incident AND x.generation=o.generation AND (x.outcome IN ('escalated','observed_recovery') OR (x.operation IS NOT NULL AND x.operation<>o.operation)))""",(incident,generation,dispatch)).fetchone()
    if not proof:
        return False
    db.execute("INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,? ,?)",(target,incident,generation,dispatch,"verified",now))
    db.execute("DELETE FROM recovery_reservations WHERE target=? AND dispatch=?",(target,dispatch))
    return True


# Phase XXXII/XXXIII: durable reservation lifecycle (ledger states; not in-memory).
RESERVATION_LIFECYCLE_STATES = (
    "pre_dispatch",
    "claimed",
    "awaiting_executor_ack",
    "verified",
    "quarantined",
    "released_undispatched",
)


@contextmanager
def _dns_reserve_file_lock(database):
    """Exclusive lock around DNS peer claim (flock on POSIX, thread lock otherwise)."""
    from pathlib import Path

    lock_path = Path(str(database) + ".dns_reserve.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock_file = open(lock_path, "a+", encoding="utf-8")
    thread_held = False
    fcntl_mod = None
    try:
        try:
            import fcntl as fcntl_mod
        except ImportError:
            fcntl_mod = None
        if fcntl_mod is not None:
            fcntl_mod.flock(lock_file.fileno(), fcntl_mod.LOCK_EX)
        else:
            _DNS_RESERVE_THREAD_LOCK.acquire()
            thread_held = True
        yield
    finally:
        if thread_held:
            _DNS_RESERVE_THREAD_LOCK.release()
        elif fcntl_mod is not None:
            try:
                fcntl_mod.flock(lock_file.fileno(), fcntl_mod.LOCK_UN)
            except Exception:
                pass
        lock_file.close()


def reserve_authoritative_dns_peer(database, *, peer, incident, generation, dispatch, now=None):
    """Authoritative DNS1/DNS2 reservation: atomic BEGIN IMMEDIATE + process flock.

    Exclusion check and claim share one writer transaction so a sibling cannot
    land between check and insert. A process-level flock serializes hosts that
    share the reservation DB path. Never leaves an orphan claim on exclusion.
    """
    if peer not in ("dns1", "dns2"):
        return "peer_invalid"
    if (
        not isinstance(dispatch, str)
        or not re.fullmatch(r"[a-f0-9]{64}", dispatch)
        or not isinstance(incident, str)
        or not incident
        or len(incident) > 256
        or type(generation) is not int
        or generation < 1
    ):
        raise ValueError("Invalid recovery reservation")
    now = time.time() if now is None else now
    if type(now) not in (int, float) or not math.isfinite(now) or now < 0:
        raise ValueError("Invalid reservation timestamp")
    target = "service:" + peer
    with _dns_reserve_file_lock(database):
        with closing(sqlite3.connect(database, timeout=10)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            recovery_reservation_schema(db)
            # Legacy single-slot table must not race the authoritative peer pair.
            if db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='dns_recovery_reservation'"
            ).fetchone():
                legacy = db.execute(
                    "SELECT 1 FROM dns_recovery_reservation WHERE state IN ('claimed','uncertain') LIMIT 1"
                ).fetchone()
                if legacy:
                    return "legacy_slot_active"
            # Global redundancy exclusion for the Technitium peer pair.
            conflict = db.execute(
                "SELECT target,state FROM recovery_reservations WHERE target IN (?,?) LIMIT 1",
                ("service:dns1", "service:dns2"),
            ).fetchone()
            if conflict:
                return "redundancy_exclusion"
            hist = db.execute(
                """SELECT 1 FROM recovery_reservation_history
                   WHERE target IN (?,?) AND state IN ('claimed','awaiting_executor_ack','quarantined')
                   AND dispatch=? LIMIT 1""",
                ("service:dns1", "service:dns2", dispatch),
            ).fetchone()
            if hist:
                return "duplicate"
            if forward_recovery_quarantine(db) or db.execute(
                "SELECT 1 FROM recovery_multi_gate LIMIT 1"
            ).fetchone():
                return "busy"
            case = db.execute(
                "SELECT generation,phase,grafana FROM resolver_cases WHERE id=?",
                (incident,),
            ).fetchone()
            if case != (generation, "resolving", "firing"):
                return "case_changed"
            row = db.execute(
                "SELECT incident,generation,dispatch,state FROM recovery_reservations WHERE target=?",
                (target,),
            ).fetchone()
            if row:
                return "quarantined" if row[3] == "quarantined" else "busy"
            if db.execute(
                "SELECT 1 FROM recovery_reservations WHERE dispatch=? "
                "UNION ALL SELECT 1 FROM recovery_reservation_history WHERE dispatch=?",
                (dispatch, dispatch),
            ).fetchone():
                return "duplicate"
            if db.execute(
                "SELECT 1 FROM recovery_reservations WHERE incident=? AND generation=?",
                (incident, generation),
            ).fetchone():
                return "busy"
            active = db.execute(
                "SELECT COUNT(*) FROM recovery_reservations WHERE state IN "
                "('pre_dispatch','claimed','awaiting_executor_ack')"
            ).fetchone()[0]
            if active >= 4:
                return "busy"
            if db.execute(
                "SELECT 1 FROM recovery_reservations WHERE target LIKE 'network:%' LIMIT 1"
            ).fetchone():
                return "busy"
            try:
                if recovery_domain_conflict(db, target):
                    return "busy"
            except (ValueError, TypeError, AttributeError, sqlite3.Error):
                return "topology_unavailable"
            recent = db.execute(
                "SELECT COUNT(*) FROM recovery_reservation_history WHERE state='claimed' AND observed>=?",
                (now - 3600,),
            ).fetchone()[0]
            pending = db.execute(
                "SELECT COUNT(*) FROM recovery_reservations WHERE state='pre_dispatch'"
            ).fetchone()[0]
            if recent + pending >= 12:
                return "busy"
            db.execute(
                "INSERT INTO recovery_reservations VALUES (?,?,?,?,?,?)",
                (target, incident, generation, dispatch, now, "claimed"),
            )
            db.execute(
                "INSERT INTO recovery_reservation_history"
                "(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,?,?)",
                (target, incident, generation, dispatch, "claimed", now),
            )
    return "claimed"


def reconcile_authoritative_dns_reservations(db, now):
    """Startup/crash reconciler for Technitium peer reservations.

    Quarantines ``service:dns1|dns2`` claims when the resolver case is missing
    or no longer ``resolving``+``firing``. Does not auto-release verified work;
    operator release remains required for ambiguous mutations.
    """
    recovery_reservation_schema(db)
    rows = db.execute(
        """SELECT r.target,r.incident,r.generation,r.dispatch,r.state
           FROM recovery_reservations r
           WHERE r.target IN ('service:dns1','service:dns2') AND r.state!='quarantined'"""
    ).fetchall()
    quarantined = 0
    for target, incident, generation, dispatch, state in rows:
        case = db.execute(
            "SELECT generation,phase,grafana FROM resolver_cases WHERE id=?",
            (incident,),
        ).fetchone()
        keep_active = (
            case == (generation, "resolving", "firing")
            and state in ("claimed", "awaiting_executor_ack", "pre_dispatch")
        )
        if keep_active:
            continue
        db.execute(
            "UPDATE recovery_reservations SET state='quarantined' WHERE target=? AND dispatch=?",
            (target, dispatch),
        )
        db.execute(
            "INSERT INTO recovery_reservation_history"
            "(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,?,?)",
            (target, incident, generation, dispatch, "quarantined", now),
        )
        quarantined += 1
    return quarantined


def settle_authoritative_dns_reservation(
    db,
    *,
    incident,
    generation,
    dispatch,
    now,
    ledger_verified: bool,
):
    """Advance DNS reservation from durable ledger verified — never invents verified_repair rows."""
    recovery_reservation_schema(db)
    rows = db.execute(
        "SELECT target,dispatch,state FROM recovery_reservations WHERE incident=? AND generation=?",
        (incident, generation),
    ).fetchall()
    for target, reserved_dispatch, state in rows:
        if state == "quarantined":
            continue
        if ledger_verified is True and reserved_dispatch == dispatch:
            next_state = "awaiting_executor_ack"
        else:
            next_state = "quarantined"
        if state == next_state:
            continue
        db.execute(
            "INSERT INTO recovery_reservation_history"
            "(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,?,?)",
            (target, incident, generation, reserved_dispatch, next_state, now),
        )
        db.execute(
            "UPDATE recovery_reservations SET state=? WHERE target=? AND dispatch=?",
            (next_state, target, reserved_dispatch),
        )
    return "awaiting_executor_ack" if ledger_verified is True else "quarantined"



def require_durable_rollback_ownership(ledger_database, *, dispatch, fence_database=None, now=None, require_phase=None):
    """Gate path on durable ledger ownership (BUG-XXXIV-005) — fail closed."""
    snap = durable_rollback_ownership_snapshot(
        ledger_database, dispatch=dispatch, fence_database=fence_database, now=now
    )
    if snap.get("ok") is not True:
        return {**snap, "allowed": False}
    if snap.get("quarantined") is True and require_phase != "quarantined":
        return {**snap, "allowed": False, "reason": "ledger_quarantined"}
    if require_phase is not None and snap.get("latest_phase") != require_phase:
        return {
            **snap,
            "allowed": False,
            "reason": "durable_phase_mismatch",
            "expected_phase": require_phase,
        }
    return {**snap, "allowed": True, "reason": "ok"}


def durable_rollback_ownership_snapshot(ledger_database, *, dispatch, fence_database=None, now=None):
    """Observational durable rollback/ledger ownership — never in-memory."""
    stamp = time.time() if now is None else float(now)
    if not isinstance(dispatch, str) or not re.fullmatch(r"[a-f0-9]{64}", dispatch):
        return {
            "ok": False,
            "reason": "dispatch_required",
            "in_memory": False,
            "durable_ledger": True,
            "observed": stamp,
            "phase": 36,
        }
    try:
        from .software_recovery_ledger import is_quarantined, latest_marker, open_existing_ledger

        try:
            open_existing_ledger(ledger_database, fence_database=fence_database, readonly=True)
        except Exception as exc:
            return {
                "ok": False,
                "reason": "ledger_unavailable",
                "detail": type(exc).__name__,
                "in_memory": False,
                "durable_ledger": True,
                "observed": stamp,
                "phase": 36,
            }
        marker = latest_marker(ledger_database, dispatch, fence_database=fence_database)
        quarantined = is_quarantined(ledger_database, dispatch, fence_database=fence_database)
        return {
            "ok": True,
            "dispatch": dispatch,
            "latest_phase": None if marker is None else marker.get("phase"),
            "quarantined": quarantined,
            "ownership": "durable_sqlite_ledger",
            "in_memory": False,
            "durable_ledger": True,
            "observed": stamp,
            "phase": 36,
        }
    except Exception as exc:
        return {
            "ok": False,
            "reason": "ledger_ownership_unavailable",
            "detail": type(exc).__name__,
            "in_memory": False,
            "durable_ledger": True,
            "observed": stamp,
            "phase": 36,
        }


def reservation_lifecycle_snapshot(database, *, now=None):
    """Observational durable reservation lifecycle from SQLite ledger only."""
    stamp = time.time() if now is None else float(now)
    counts = {state: 0 for state in RESERVATION_LIFECYCLE_STATES}
    active = []
    history = []
    try:
        with closing(sqlite3.connect(database)) as db:
            recovery_reservation_schema(db)
            for target, incident, generation, dispatch, created, state in db.execute(
                "SELECT target,incident,generation,dispatch,created,state FROM recovery_reservations ORDER BY created"
            ):
                counts[state] = counts.get(state, 0) + 1
                active.append(
                    {
                        "target": target,
                        "incident": incident,
                        "generation": generation,
                        "dispatch": dispatch,
                        "created": created,
                        "state": state,
                        "durable": True,
                    }
                )
            for row in db.execute(
                "SELECT target,incident,generation,dispatch,state,observed FROM recovery_reservation_history ORDER BY seq DESC LIMIT 50"
            ):
                history.append(
                    {
                        "target": row[0],
                        "incident": row[1],
                        "generation": row[2],
                        "dispatch": row[3],
                        "state": row[4],
                        "observed": row[5],
                        "durable": True,
                    }
                )
                if row[4] in counts:
                    pass
    except sqlite3.Error as exc:
        return {
            "ok": False,
            "reason": "reservation_ledger_unavailable",
            "detail": type(exc).__name__,
            "in_memory": False,
            "observed": stamp,
        }
    return {
        "ok": True,
        "counts": counts,
        "active": active,
        "recent_history": history,
        "states": list(RESERVATION_LIFECYCLE_STATES),
        "in_memory": False,
        "durable_ledger": True,
        "observed": stamp,
        "phase": 36,
    }
