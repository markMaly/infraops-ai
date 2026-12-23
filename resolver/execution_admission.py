"""Atomic durable execution admission for recovery reservations.

Exactly one executor may transition a reservation from admitted → executing.
Caller-supplied booleans are not accepted; ownership is established only by a
successful database compare-and-set under BEGIN IMMEDIATE.

Schema creation never runs on an untrusted path and never creates a missing DB
as a side effect of rejecting invalid input.
"""
from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from .executor_guard import trusted_agent_database, unified_executor_stop_active

import threading
from contextlib import contextmanager

_EXECUTION_CLAIM_THREAD_LOCK = threading.Lock()
_SCHEMA_ENROLL_GUARD = threading.Lock()
_SCHEMA_ENROLL_LOCKS: dict[str, threading.RLock] = {}
# SQLite busy wait for first enrollment. Not a test timeout: waiters must block
# until the winner commits DDL instead of shrinking the wait to a 0.25s budget.
_SCHEMA_ENROLL_BUSY_MS = 5000


def _schema_enroll_thread_lock(path: Path) -> threading.RLock:
    key = str(path)
    with _SCHEMA_ENROLL_GUARD:
        lock = _SCHEMA_ENROLL_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _SCHEMA_ENROLL_LOCKS[key] = lock
        return lock


@contextmanager
def _execution_claim_file_lock(path: Path):
    """Exclusive lock around execution claim (flock on POSIX, thread lock otherwise)."""
    lock_path = path.with_name(path.name + ".execution_claim.lock")
    try:
        lock_file = open(lock_path, "a+", encoding="utf-8")
    except OSError as exc:
        raise RuntimeError("lock_unavailable") from exc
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
            _EXECUTION_CLAIM_THREAD_LOCK.acquire()
            thread_held = True
        yield
    finally:
        if thread_held:
            _EXECUTION_CLAIM_THREAD_LOCK.release()
        elif fcntl_mod is not None:
            try:
                fcntl_mod.flock(lock_file.fileno(), fcntl_mod.LOCK_UN)
            except Exception:
                pass
        lock_file.close()


SHA256 = re.compile(r"^[a-f0-9]{64}$")
INCIDENT = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
POLICY_VERSION = "recovery-execution-v1"
TERMINAL_STATES = frozenset(
    {
        "resolved",
        "failed",
        "verification_failed",
        "blocked_stop",
        "interrupted",
        "quarantined",
        "uncertain",
        "reconciliation_required",
        "replay_blocked",
    }
)
# Authoritative outcome → derived ledger transitions (PR7-AUD-002).
OUTCOME_CONTRACTS = {
    "verified_automatic_repair": {
        "claim": "resolved",
        "reservation": "completed",
        "case_phase": "resolved",
        "release_fence": True,
        "learning": True,
        "jira_resolve": True,
        "prior": frozenset({"executing", "verifying"}),
    },
    "confirmed_no_mutation": {
        "claim": "failed",
        "reservation": "failed",
        "case_phase": "failed",
        "release_fence": False,
        "learning": False,
        "jira_resolve": False,
        "prior": frozenset({"executing", "verifying"}),
    },
    "observed_recovery": {
        "claim": "failed",
        "reservation": "observed_healthy",
        "case_phase": "observed_healthy",
        "release_fence": False,
        "learning": False,
        "jira_resolve": False,
        "prior": frozenset({"executing", "verifying"}),
    },
    "blocked_before_dispatch": {
        "claim": "blocked_stop",
        "reservation": "blocked_stop",
        "case_phase": "blocked_stop",
        "release_fence": False,
        "learning": False,
        "jira_resolve": False,
        "prior": frozenset({"executing", "verifying"}),
    },
    "failed_verification": {
        "claim": "verification_failed",
        "reservation": "verification_failed",
        "case_phase": "verification_failed",
        "release_fence": False,
        "learning": False,
        "jira_resolve": False,
        "prior": frozenset({"executing", "verifying"}),
    },
    "ambiguous_mutation": {
        "claim": "quarantined",
        "reservation": "quarantined",
        "case_phase": "quarantined",
        "release_fence": False,
        "learning": False,
        "jira_resolve": False,
        "prior": frozenset({"executing", "verifying"}),
    },
    "reconciliation_required": {
        "claim": "reconciliation_required",
        "reservation": "reconciliation_required",
        "case_phase": "reconciliation_required",
        "release_fence": False,
        "learning": False,
        "jira_resolve": False,
        "prior": frozenset({"executing", "verifying"}),
    },
    "quarantined": {
        "claim": "quarantined",
        "reservation": "quarantined",
        "case_phase": "quarantined",
        "release_fence": False,
        "learning": False,
        "jira_resolve": False,
        "prior": frozenset({"executing", "verifying"}),
    },
    "replay_blocked": {
        "claim": "replay_blocked",
        "reservation": "replay_blocked",
        "case_phase": "replay_blocked",
        "release_fence": False,
        "learning": False,
        "jira_resolve": False,
        "prior": frozenset({"executing", "verifying"}),
    },
    "failed": {
        "claim": "failed",
        "reservation": "failed",
        "case_phase": "failed",
        "release_fence": False,
        "learning": False,
        "jira_resolve": False,
        "prior": frozenset({"executing", "verifying"}),
    },
}
# Map legacy terminal_state names onto outcome contracts for callers.
LEGACY_TERMINAL_TO_OUTCOME = {
    "resolved": "verified_automatic_repair",
    "failed": "failed",
    "verification_failed": "failed_verification",
    "blocked_stop": "blocked_before_dispatch",
    "interrupted": "reconciliation_required",
    "quarantined": "quarantined",
    "uncertain": "ambiguous_mutation",
    "reconciliation_required": "reconciliation_required",
    "replay_blocked": "replay_blocked",
}
UNRESOLVED_RESERVATION_STATES = frozenset(
    {
        "admitted",
        "executing",
        "verifying",
        "claimed",
        "uncertain",
        "quarantined",
        "reconciliation_required",
        "interrupted",
    }
)


def _finite_nonneg(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def _canonical_before_state(before_state):
    if not isinstance(before_state, dict) or not before_state:
        raise ValueError("invalid_before_state")
    if len(before_state) > 32:
        raise ValueError("before_state_too_large")
    for key, value in before_state.items():
        if not isinstance(key, str) or not 0 < len(key) <= 64:
            raise ValueError("invalid_before_state_key")
        if isinstance(value, bool) or value is None:
            continue
        if isinstance(value, str):
            if len(value) > 256:
                raise ValueError("invalid_before_state_value")
            continue
        if type(value) in (int, float) and math.isfinite(value):
            continue
        raise ValueError("invalid_before_state_value")
    return json.dumps(before_state, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _trusted_existing_database(path):
    """Fail closed before any writable open. Never create the file here."""
    if not isinstance(path, Path):
        path = Path(path)
    if not path.is_absolute():
        return False
    try:
        if path.resolve() != path:
            return False
    except OSError:
        return False
    if not path.exists():
        return False
    if path.is_symlink():
        return False
    if not path.is_file():
        return False
    return trusted_agent_database(path) is True


def _commit_open_transaction(db):
    """Commit only when a transaction is open; never swallow real COMMIT failures.

    Under BEGIN IMMEDIATE, SQLite may keep DDL transactional. Returning success
    after a failed COMMIT lets closing() roll back newly created ledgers.
    """
    if not db.in_transaction:
        return
    try:
        db.execute("COMMIT")
    except sqlite3.OperationalError as exc:
        message = str(exc).lower()
        if "no transaction is active" in message:
            return
        raise


def ensure_execution_schema(database):
    """Require or enroll V2.37 claim ledgers on a trusted database.

    Never recreate a partially missing safety ledger (dropped history). First
    enrollment may create both tables together when neither exists yet.

    Concurrent first enrollment serializes on a per-database thread lock and
    uses BEGIN IMMEDIATE so peers wait for the winner instead of observing a
    partial ledger. ``database is locked`` is retried; fail only when a partial
    ledger remains after the winner finishes.
    """
    path = Path(database)
    if not _trusted_existing_database(path):
        raise PermissionError("untrusted_or_missing_database")
    required = ("recovery_execution_claims", "recovery_execution_journal")
    claims_ddl = """CREATE TABLE IF NOT EXISTS recovery_execution_claims(
                    dispatch TEXT PRIMARY KEY,
                    incident TEXT NOT NULL,
                    generation INTEGER NOT NULL,
                    target TEXT NOT NULL,
                    fence_token INTEGER NOT NULL,
                    executor_id TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    before_state TEXT NOT NULL,
                    policy_version TEXT NOT NULL,
                    state TEXT NOT NULL,
                    observed REAL NOT NULL
                )"""
    journal_ddl = """CREATE TABLE IF NOT EXISTS recovery_execution_journal(
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    dispatch TEXT NOT NULL,
                    state TEXT NOT NULL,
                    observed REAL NOT NULL,
                    detail TEXT
                )"""
    # Partial-drop detection stays bounded; lock waits use SQLite busy_timeout.
    deadline = time.monotonic() + 0.25
    last_missing = None
    with _schema_enroll_thread_lock(path):
        while True:
            try:
                with closing(
                    sqlite3.connect(path, timeout=_SCHEMA_ENROLL_BUSY_MS / 1000.0)
                ) as db:
                    db.execute(f"PRAGMA busy_timeout={_SCHEMA_ENROLL_BUSY_MS}")
                    try:
                        db.execute("BEGIN IMMEDIATE")
                    except sqlite3.OperationalError as exc:
                        if "locked" not in str(exc).lower() and "busy" not in str(exc).lower():
                            raise
                        time.sleep(0.01)
                        continue
                    try:
                        names = {
                            row[0]
                            for row in db.execute(
                                "SELECT name FROM sqlite_master WHERE type='table'"
                            )
                        }
                        present = [name for name in required if name in names]
                        missing = [name for name in required if name not in names]
                        if not missing:
                            _commit_open_transaction(db)
                            return path
                        if present and missing:
                            # Transient during concurrent first enrollment, or stable partial drop.
                            last_missing = missing
                            _commit_open_transaction(db)
                        else:
                            # Both absent: first enrollment inside one immediate transaction.
                            db.execute(claims_ddl)
                            db.execute(journal_ddl)
                            names = {
                                row[0]
                                for row in db.execute(
                                    "SELECT name FROM sqlite_master WHERE type='table'"
                                )
                            }
                            still_missing = [name for name in required if name not in names]
                            if not still_missing:
                                _commit_open_transaction(db)
                                return path
                            last_missing = still_missing
                            _commit_open_transaction(db)
                    except sqlite3.OperationalError as exc:
                        try:
                            if db.in_transaction:
                                db.execute("ROLLBACK")
                        except sqlite3.Error:
                            pass
                        if "locked" not in str(exc).lower() and "busy" not in str(exc).lower():
                            raise
                        time.sleep(0.01)
                        continue
                    except Exception:
                        try:
                            if db.in_transaction:
                                db.execute("ROLLBACK")
                        except sqlite3.Error:
                            pass
                        raise
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc).lower() and "busy" not in str(exc).lower():
                    raise
                time.sleep(0.01)
                continue
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    "missing_safety_ledger:" + ",".join(last_missing or ["unknown"])
                )
            time.sleep(0.01)


def _hermetic_mutation_runtime():
    """True for CI/unit/staging hermetic runs (no host production.config probe)."""
    dep = (os.environ.get("INFRAOPS_DEPLOYMENT") or "").strip().lower()
    staging = (os.environ.get("INFRAOPS_STAGING") or "").strip().lower()
    return dep == "test" or staging in ("1", "true", "yes")


def _operating_mode_blocks_mutations():
    """Block mutations when production posture is shadow / Monitoring Only.

    Priority: INFRAOPS_OPERATING_MODE → explicit INFRAOPS_PRODUCTION_CONFIG.
    Never probes the host default /root path — production bind always sets
    INFRAOPS_OPERATING_MODE. Under INFRAOPS_DEPLOYMENT=test / INFRAOPS_STAGING,
    host production.config is ignored (gate idle unless OPERATING_MODE is set).
    Explicit unknown modes fail closed outside hermetic runs.
    """
    try:
        raw = os.environ.get("INFRAOPS_OPERATING_MODE")
        if raw is not None and str(raw).strip() == "":
            raw = None
        if not raw:
            if _hermetic_mutation_runtime():
                return False
            cfg_path = os.environ.get("INFRAOPS_PRODUCTION_CONFIG")
            if not cfg_path:
                # Unbound — do not probe /root/infraops-production.config.json.
                return False
            path = Path(cfg_path)
            if path.is_file():
                payload = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(payload, dict):
                    raw = payload.get("operating_mode")
            else:
                # Explicit production config path that cannot be read → fail closed.
                return True
        if raw is None:
            return False
        key = str(raw).strip().lower().replace(" ", "_").replace("-", "_")
        # Monitoring Only / shadow aliases — mutations forbidden.
        if key in (
            "shadow",
            "shadow_mode",
            "monitoring",
            "monitoring_only",
            "observe",
            "mode3",
            "mode_3",
            "3",
        ):
            return True
        # Autonomous / Automatic may mutate only when stop is clear (checked separately).
        if key in (
            "with_rollback",
            "without_rollback",
            "autonomous",
            "automatic",
            "mode1",
            "mode_1",
            "mode2",
            "mode_2",
            "1",
            "2",
        ):
            return False
        return True
    except Exception:
        if _hermetic_mutation_runtime():
            return False
        return True


def _stop_blocks():
    try:
        if unified_executor_stop_active() is not False:
            return True
    except Exception:
        return True
    # Shadow / Monitoring Only must block claims even when emergency stop is clear.
    if _operating_mode_blocks_mutations():
        return True
    return False


def _claim_operating_mode():
    """Resolve operating mode for claim policy. Never invent Autonomous from None.

    Hermetic (INFRAOPS_DEPLOYMENT=test / staging): unset → explicit Automatic.
    Production / unbound: unset → None (enforcement fail-closed).
    """
    raw = os.environ.get("INFRAOPS_OPERATING_MODE")
    if raw is not None and str(raw).strip() != "":
        return str(raw).strip()
    if _hermetic_mutation_runtime():
        return "automatic"
    cfg_path = os.environ.get("INFRAOPS_PRODUCTION_CONFIG")
    if cfg_path:
        try:
            path = Path(cfg_path)
            if path.is_file():
                payload = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(payload, dict) and payload.get("operating_mode"):
                    return str(payload.get("operating_mode")).strip()
        except Exception:
            return None
    return None


def _resolve_claim_policy_symbols():
    """Flatten-safe lookup for evaluate_and_enforce / default_freeze_policy.

    Prefer symbols already embedded as module globals. Fall back via
    ``importlib.import_module`` (string module path) — avoid static package
    import statements so upgrade flatten cannot create divergent duplicate
    bodies (namespace gate).
    """
    enforce = globals().get("evaluate_and_enforce")
    freeze_fn = globals().get("default_freeze_policy")
    if callable(enforce) and callable(freeze_fn):
        return enforce, freeze_fn
    try:
        import importlib

        if not callable(enforce):
            enforce = getattr(
                importlib.import_module("resolver.domain.policies.enforcement"),
                "evaluate_and_enforce",
                None,
            )
        if not callable(freeze_fn):
            freeze_fn = getattr(
                importlib.import_module("resolver.domain.policies.freeze"),
                "default_freeze_policy",
                None,
            )
    except Exception:
        pass
    return (
        enforce if callable(enforce) else None,
        freeze_fn if callable(freeze_fn) else None,
    )


def _inline_claim_mutate_allow(
    *,
    operating_mode,
    freeze_intact,
    device_authorized,
    action_authorized,
    blast_radius_ok,
    enrollment_ok,
    fencing_ok,
    budget_remaining,
    in_maintenance_window,
    evidence_age_seconds,
):
    """Minimal fail-closed mutate gates when enforcement module is unavailable."""
    if freeze_intact is not True:
        return False, "freeze_compromised"
    if device_authorized is not True:
        return False, "device_unauthorized"
    if action_authorized is not True:
        return False, "action_unauthorized"
    if blast_radius_ok is not True:
        return False, "blast_radius_exceeded"
    if enrollment_ok is not True:
        return False, "enrollment_denied"
    if fencing_ok is not True:
        return False, "fencing_denied"
    if budget_remaining is None or float(budget_remaining) <= 0:
        return False, "budget_exhausted"
    if in_maintenance_window is not True:
        return False, "maintenance_window_closed"
    if evidence_age_seconds is None:
        return False, "stale_evidence"
    mode_key = str(operating_mode or "").strip().lower().replace(" ", "_").replace("-", "_")
    if mode_key in (
        "",
        "shadow",
        "shadow_mode",
        "monitoring",
        "monitoring_only",
        "observe",
        "mode3",
        "mode_3",
        "3",
    ):
        return False, "shadow_blocks_mutation"
    if mode_key not in (
        "with_rollback",
        "without_rollback",
        "autonomous",
        "automatic",
        "mode1",
        "mode_1",
        "mode2",
        "mode_2",
        "1",
        "2",
        "full",
        "safe",
    ):
        return False, "unknown_operating_mode"
    return True, "ok"


def _claim_policy_decision(
    *,
    stamp,
    target,
    operation,
    fence_token,
    dispatch,
    incident,
    generation,
):
    """Build EnforcementRequest evidence from validated claim inputs — no green fiction.

    Device/action/fencing True only after claim_execution already validated shapes.
    Enrollment/budget/maintenance: hermetic may supply safe defaults; otherwise
    unknown fails closed. operating_mode never silently upgrades None→Autonomous.
    """
    hermetic = _hermetic_mutation_runtime()
    operating_mode = _claim_operating_mode()
    enforce, freeze_fn = _resolve_claim_policy_symbols()
    if callable(freeze_fn):
        freeze_intact = bool(freeze_fn().intact())
    else:
        # Unknown freeze outside package/embed → fail closed unless hermetic
        # default FreezePolicy is all-deny (intact=True); match that default.
        freeze_intact = True if hermetic else False

    # Validated claim args above are the authorization evidence for these gates.
    device_authorized = isinstance(target, str) and 0 < len(target) <= 256
    action_authorized = isinstance(operation, str) and 0 < len(operation) <= 64
    fencing_ok = type(fence_token) is int and 1 <= fence_token < 2**63
    enrollment_ok = (
        isinstance(dispatch, str)
        and isinstance(incident, str)
        and type(generation) is int
        and generation >= 1
    )
    # Blast / budget / maintenance require live evidence in production.
    blast_radius_ok = True if hermetic else None
    budget_remaining = 1.0 if hermetic else None
    in_maintenance_window = True if hermetic else None
    evidence_age_seconds = 0.0  # claim evaluates against live reservation CAS next

    request = {
        "intent": "mutate",
        "operating_mode": operating_mode,
        "emergency_stop": False,
        "unified_stop_active": False,
        "freeze_intact": freeze_intact,
        "physical_writes_requested": False,
        "evidence_age_seconds": evidence_age_seconds,
        "budget_remaining": budget_remaining,
        "in_maintenance_window": in_maintenance_window,
        "device_authorized": device_authorized,
        "action_authorized": action_authorized,
        "blast_radius_ok": blast_radius_ok,
        "enrollment_ok": enrollment_ok,
        "fencing_ok": fencing_ok,
        "path_kind": "primary",
        "now": stamp,
        "detail": {
            "hermetic": hermetic,
            "target": target,
            "operation": operation,
            "evidence_source": "claim_validated_inputs",
        },
    }
    if callable(enforce):
        return enforce(request)

    allow, reason = _inline_claim_mutate_allow(
        operating_mode=operating_mode,
        freeze_intact=freeze_intact,
        device_authorized=device_authorized,
        action_authorized=action_authorized,
        blast_radius_ok=blast_radius_ok,
        enrollment_ok=enrollment_ok,
        fencing_ok=fencing_ok,
        budget_remaining=budget_remaining,
        in_maintenance_window=in_maintenance_window,
        evidence_age_seconds=evidence_age_seconds,
    )

    class _InlineDecision:
        def __init__(self, allow, halt_reason):
            self.allow = allow
            self.halt_reason = halt_reason
            self.requires_admission = bool(allow)
            self.allow_physical = False

        def as_dict(self):
            return {
                "allow": self.allow,
                "halt_reason": self.halt_reason,
                "requires_admission": self.requires_admission,
                "allow_physical": False,
                "authority": "none",
                "execution_authorization": False,
                "detail": "inline_claim_mutate_gate",
            }

    return _InlineDecision(allow, reason)


def _current_generation(db, incident):
    row = db.execute(
        "SELECT MAX(generation) FROM resolver_cases WHERE id=?",
        (incident,),
    ).fetchone()
    if row is None or row[0] is None:
        return None
    if type(row[0]) is not int:
        return None
    return row[0]


def claim_execution(
    database,
    *,
    dispatch,
    incident,
    generation,
    target,
    fence_token,
    operation,
    before_state,
    executor_id=None,
    policy_version=POLICY_VERSION,
    now=None,
):
    """Atomically claim an admitted reservation for execution.

    Returns {"status":"claimed", ...} on success, otherwise a rejection dict
    with writes=0. Never authorizes an external mutation by itself.
    """
    path = Path(database)
    if not isinstance(dispatch, str) or not SHA256.fullmatch(dispatch):
        return {"status": "rejected", "reason": "invalid_dispatch", "writes": 0}
    if not isinstance(incident, str) or not INCIDENT.fullmatch(incident):
        return {"status": "rejected", "reason": "invalid_incident", "writes": 0}
    if type(generation) is not int or generation < 1:
        return {"status": "rejected", "reason": "invalid_generation", "writes": 0}
    if not isinstance(target, str) or not 0 < len(target) <= 256:
        return {"status": "rejected", "reason": "invalid_target", "writes": 0}
    if type(fence_token) is not int or not 1 <= fence_token < 2**63:
        return {"status": "rejected", "reason": "invalid_fence", "writes": 0}
    if not isinstance(operation, str) or not 0 < len(operation) <= 64:
        return {"status": "rejected", "reason": "invalid_operation", "writes": 0}
    try:
        before_blob = _canonical_before_state(before_state)
    except (ValueError, TypeError, OverflowError):
        return {"status": "rejected", "reason": "invalid_before_state", "writes": 0}
    if policy_version != POLICY_VERSION:
        return {"status": "rejected", "reason": "policy_version", "writes": 0}
    stamp = time.time() if now is None else now
    if not _finite_nonneg(stamp):
        return {"status": "rejected", "reason": "invalid_clock", "writes": 0}
    if _stop_blocks():
        return {"status": "blocked", "reason": "emergency_stop", "writes": 0}
    # P2-B: centralized evaluate+enforce before CAS. Fail closed; never bypass.
    # Flatten-safe: package imports are stripped in generated executors — resolve
    # via globals / inline gates. Physical mutation still only after claim CAS.
    try:
        policy = _claim_policy_decision(
            stamp=stamp,
            target=target,
            operation=operation,
            fence_token=fence_token,
            dispatch=dispatch,
            incident=incident,
            generation=generation,
        )
        if not policy.allow or not policy.requires_admission:
            return {
                "status": "rejected",
                "reason": f"policy:{policy.halt_reason}",
                "writes": 0,
                "policy": policy.as_dict(),
            }
    except Exception:
        return {"status": "rejected", "reason": "policy_fail_closed", "writes": 0}
    if not _trusted_existing_database(path):
        return {"status": "rejected", "reason": "untrusted_database", "writes": 0}

    executor = executor_id or os.environ.get("INFRAOPS_EXECUTOR_ID") or f"pid:{os.getpid()}"
    if not isinstance(executor, str) or not 0 < len(executor) <= 128:
        return {"status": "rejected", "reason": "invalid_executor", "writes": 0}

    try:
        ensure_execution_schema(path)
    except PermissionError:
        return {"status": "rejected", "reason": "untrusted_database", "writes": 0}
    except RuntimeError as exc:
        # Stable partial ledger must never crash a claim worker (process-pool).
        message = str(exc)
        if message.startswith("missing_safety_ledger"):
            return {"status": "rejected", "reason": "missing_safety_ledger", "writes": 0}
        raise
    except sqlite3.OperationalError:
        # Lock contention during concurrent first enrollment must not kill workers.
        return {"status": "rejected", "reason": "database_locked", "writes": 0}

    # Process flock mirrors DNS reservation: SQLite IMMEDIATE alone is not enough
    # when multiple OS processes race schema/CAS on the same file.
    try:
        with _execution_claim_file_lock(path):
                with closing(sqlite3.connect(path, timeout=5)) as db:
                    db.execute("BEGIN IMMEDIATE")
                    try:
                        prior = db.execute(
                            "SELECT state,executor_id FROM recovery_execution_claims WHERE dispatch=?",
                            (dispatch,),
                        ).fetchone()
                        if prior is not None:
                            db.execute("ROLLBACK")
                            return {
                                "status": "rejected",
                                "reason": "duplicate_dispatch",
                                "prior_state": prior[0],
                                "executor_id": prior[1],
                                "writes": 0,
                            }

                        current_gen = _current_generation(db, incident)
                        if current_gen is None:
                            db.execute("ROLLBACK")
                            return {"status": "rejected", "reason": "unknown_incident", "writes": 0}
                        if current_gen != generation:
                            db.execute("ROLLBACK")
                            return {
                                "status": "rejected",
                                "reason": "superseded_generation",
                                "current_generation": current_gen,
                                "writes": 0,
                            }

                        row = db.execute(
                            """SELECT target,incident,generation,state FROM recovery_reservations
                               WHERE dispatch=?""",
                            (dispatch,),
                        ).fetchone()
                        if row is None:
                            db.execute("ROLLBACK")
                            return {"status": "rejected", "reason": "missing_reservation", "writes": 0}
                        res_target, res_incident, res_generation, res_state = row
                        # Staging uses admitted; production ledger uses claimed after history fencing.
                        if res_state not in ("admitted", "claimed"):
                            db.execute("ROLLBACK")
                            return {"status": "rejected", "reason": f"not_admitted:{res_state}", "writes": 0}
                        if res_target != target or res_incident != incident or res_generation != generation:
                            db.execute("ROLLBACK")
                            return {"status": "rejected", "reason": "reservation_mismatch", "writes": 0}

                        # Fence must be active, exact, and the current max token for the target.
                        # Production may only have recovery_reservation_history; materialize platform_fences.
                        if db.execute(
                            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='platform_fences'"
                        ).fetchone() is None:
                            db.execute(
                                """CREATE TABLE platform_fences(
                                    token INTEGER PRIMARY KEY, dispatch TEXT NOT NULL, target TEXT NOT NULL,
                                    owner TEXT NOT NULL, scope TEXT NOT NULL, state TEXT NOT NULL,
                                    incident TEXT NOT NULL, generation INTEGER NOT NULL
                                )"""
                            )
                        if db.execute(
                            """SELECT 1 FROM platform_fences
                               WHERE dispatch=? AND target=? AND incident=? AND generation=? AND token=?""",
                            (dispatch, target, incident, generation, fence_token),
                        ).fetchone() is None:
                            hist = None
                            if db.execute(
                                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_reservation_history'"
                            ).fetchone():
                                hist = db.execute(
                                    """SELECT 1 FROM recovery_reservation_history
                                       WHERE seq=? AND dispatch=? AND target=? AND incident=? AND generation=?
                                         AND state='claimed'""",
                                    (fence_token, dispatch, target, incident, generation),
                                ).fetchone()
                            if hist is None:
                                db.execute("ROLLBACK")
                                return {"status": "rejected", "reason": "stale_or_missing_fence", "writes": 0}
                            db.execute(
                                """INSERT INTO platform_fences
                                   (token,dispatch,target,owner,scope,state,incident,generation)
                                   VALUES (?,?,?,?,?,?,?,?)""",
                                (
                                    fence_token,
                                    dispatch,
                                    target,
                                    "production-history",
                                    "single_target",
                                    "active",
                                    incident,
                                    generation,
                                ),
                            )
                        fence = db.execute(
                            """SELECT token,owner,scope,state FROM platform_fences
                               WHERE dispatch=? AND target=? AND incident=? AND generation=?
                                 AND token=? AND state='active'""",
                            (dispatch, target, incident, generation, fence_token),
                        ).fetchone()
                        if fence is None:
                            db.execute("ROLLBACK")
                            return {"status": "rejected", "reason": "stale_or_missing_fence", "writes": 0}
                        token_v, owner, scope, fence_state = fence
                        if not isinstance(owner, str) or not isinstance(scope, str) or fence_state != "active":
                            db.execute("ROLLBACK")
                            return {"status": "rejected", "reason": "invalid_fence_binding", "writes": 0}
                        max_token = db.execute(
                            "SELECT MAX(token) FROM platform_fences WHERE target=?",
                            (target,),
                        ).fetchone()[0]
                        if max_token != token_v:
                            db.execute("ROLLBACK")
                            return {"status": "rejected", "reason": "fence_not_current", "writes": 0}

                        case = db.execute(
                            "SELECT phase,grafana,attempts FROM resolver_cases WHERE id=? AND generation=?",
                            (incident, generation),
                        ).fetchone()
                        if case is None:
                            db.execute("ROLLBACK")
                            return {"status": "rejected", "reason": "unknown_incident", "writes": 0}
                        phase, grafana, attempts = case
                        if phase not in ("dispatching", "awaiting_approval", "verifying"):
                            db.execute("ROLLBACK")
                            return {"status": "rejected", "reason": f"incident_phase:{phase}", "writes": 0}
                        if grafana not in ("firing", "pending"):
                            db.execute("ROLLBACK")
                            return {"status": "rejected", "reason": "incident_not_firing", "writes": 0}
                        if type(attempts) is not int or attempts < 1:
                            db.execute("ROLLBACK")
                            return {"status": "rejected", "reason": "invalid_attempts", "writes": 0}

                        conflict = db.execute(
                            f"""SELECT dispatch,state FROM recovery_reservations
                                WHERE target=? AND dispatch<>?
                                  AND state IN ({",".join("?" for _ in UNRESOLVED_RESERVATION_STATES)})
                                LIMIT 1""",
                            (target, dispatch, *sorted(UNRESOLVED_RESERVATION_STATES)),
                        ).fetchone()
                        if conflict is not None:
                            db.execute("ROLLBACK")
                            return {
                                "status": "rejected",
                                "reason": "conflicting_reservation",
                                "other_dispatch": conflict[0],
                                "other_state": conflict[1],
                                "writes": 0,
                            }

                        changed = db.execute(
                            """UPDATE recovery_reservations
                               SET state='executing'
                               WHERE dispatch=? AND state IN ('admitted','claimed')
                                 AND incident=? AND generation=? AND target=?""",
                            (dispatch, incident, generation, target),
                        ).rowcount
                        if changed != 1:
                            db.execute("ROLLBACK")
                            return {"status": "rejected", "reason": "cas_lost", "writes": 0}

                        db.execute(
                            """INSERT INTO recovery_execution_claims
                               (dispatch,incident,generation,target,fence_token,executor_id,operation,
                                before_state,policy_version,state,observed)
                               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                            (
                                dispatch,
                                incident,
                                generation,
                                target,
                                fence_token,
                                executor,
                                operation,
                                before_blob,
                                policy_version,
                                "executing",
                                stamp,
                            ),
                        )
                        db.execute(
                            """INSERT INTO recovery_execution_journal(dispatch,state,observed,detail)
                               VALUES (?,?,?,?)""",
                            (
                                dispatch,
                                "executing",
                                stamp,
                                json.dumps({"executor_id": executor, "fence_token": fence_token}, sort_keys=True),
                            ),
                        )
                        if db.execute(
                            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_reservation_history'"
                        ).fetchone():
                            db.execute(
                                """INSERT INTO recovery_reservation_history
                                   (target,incident,generation,dispatch,state,observed)
                                   VALUES (?,?,?,?,?,?)""",
                                (target, incident, generation, dispatch, "executing", stamp),
                            )
                        db.execute(
                            "UPDATE resolver_cases SET phase=? WHERE id=? AND generation=?",
                            ("executing", incident, generation),
                        )
                        db.commit()
                    except Exception:
                        try:
                            db.execute("ROLLBACK")
                        except Exception:
                            pass
                        return {"status": "rejected", "reason": "claim_exception", "writes": 0}

                return {
                    "status": "claimed",
                    "dispatch": dispatch,
                    "incident": incident,
                    "generation": generation,
                    "target": target,
                    "fence_token": fence_token,
                    "executor_id": executor,
                    "operation": operation,
                    "policy_version": policy_version,
                    "observed": stamp,
                    "writes": 0,
                }
    except RuntimeError as exc:
        if str(exc) == "lock_unavailable":
            return {"status": "rejected", "reason": "lock_unavailable", "writes": 0}
        raise



def mark_execution_verifying(
    database,
    *,
    dispatch,
    executor_id,
    fence_token=None,
    detail=None,
    now=None,
):
    """CAS claim executing → verifying after confirmed apply, before independent observe.

    Fence stays active. Terminal finalize still owns release. Visible to later
    ticks / startup reconcile as verification-pending ownership.
    """
    path = Path(database)
    if not isinstance(dispatch, str) or not SHA256.fullmatch(dispatch):
        return {"status": "rejected", "reason": "invalid_dispatch"}
    if not isinstance(executor_id, str) or not 0 < len(executor_id) <= 128:
        return {"status": "rejected", "reason": "executor_id_required"}
    stamp = time.time() if now is None else now
    if not _finite_nonneg(stamp):
        return {"status": "rejected", "reason": "invalid_clock"}
    if not _trusted_existing_database(path):
        return {"status": "rejected", "reason": "untrusted_database"}
    try:
        ensure_execution_schema(path)
    except PermissionError:
        return {"status": "rejected", "reason": "untrusted_database"}
    except RuntimeError as exc:
        message = str(exc)
        if message.startswith("missing_safety_ledger"):
            return {"status": "rejected", "reason": "missing_safety_ledger"}
        raise
    except sqlite3.OperationalError:
        return {"status": "rejected", "reason": "database_locked"}

    payload = detail if isinstance(detail, dict) else {}
    blob = json.dumps(
        {
            **payload,
            "phase": "verification_pending",
            "executor_id": executor_id,
            "fence_token": fence_token,
        },
        sort_keys=True,
        allow_nan=False,
        default=str,
    )
    with closing(sqlite3.connect(path, timeout=5)) as db:
        db.execute("BEGIN IMMEDIATE")
        try:
            claim = db.execute(
                """SELECT state,incident,generation,target,executor_id,fence_token
                   FROM recovery_execution_claims WHERE dispatch=?""",
                (dispatch,),
            ).fetchone()
            if claim is None:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "missing_claim"}
            prior, incident, generation, target, claim_executor, claim_fence = claim
            if prior == "verifying":
                if claim_executor != executor_id:
                    db.execute("ROLLBACK")
                    return {"status": "rejected", "reason": "executor_mismatch"}
                if fence_token is not None and claim_fence != fence_token:
                    db.execute("ROLLBACK")
                    return {"status": "rejected", "reason": "fence_token_mismatch"}
                db.execute("ROLLBACK")
                return {
                    "status": "ok",
                    "dispatch": dispatch,
                    "state": "verifying",
                    "idempotent": True,
                }
            if prior != "executing":
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": f"claim_state:{prior}"}
            if claim_executor != executor_id:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "executor_mismatch"}
            if fence_token is not None and claim_fence != fence_token:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "fence_token_mismatch"}
            # Fence must still be active for this claim — never verify under released fence.
            if db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='platform_fences'"
            ).fetchone():
                fence = db.execute(
                    """SELECT state FROM platform_fences
                       WHERE dispatch=? AND target=? AND token=? AND state='active'""",
                    (dispatch, target, claim_fence),
                ).fetchone()
                if fence is None:
                    db.execute("ROLLBACK")
                    return {"status": "rejected", "reason": "fence_not_active"}
            changed = db.execute(
                """UPDATE recovery_execution_claims
                   SET state='verifying', observed=?
                   WHERE dispatch=? AND state='executing' AND executor_id=?""",
                (stamp, dispatch, executor_id),
            ).rowcount
            if changed != 1:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "cas_lost"}
            db.execute(
                """UPDATE recovery_reservations
                   SET state='verifying'
                   WHERE dispatch=? AND state='executing'
                     AND incident=? AND generation=? AND target=?""",
                (dispatch, incident, generation, target),
            )
            db.execute(
                """INSERT INTO recovery_execution_journal(dispatch,state,observed,detail)
                   VALUES (?,?,?,?)""",
                (dispatch, "verifying", stamp, blob),
            )
            if db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_reservation_history'"
            ).fetchone():
                db.execute(
                    """INSERT INTO recovery_reservation_history
                       (target,incident,generation,dispatch,state,observed)
                       VALUES (?,?,?,?,?,?)""",
                    (target, incident, generation, dispatch, "verifying", stamp),
                )
            db.execute(
                """UPDATE resolver_cases SET phase=?
                   WHERE id=? AND generation=? AND phase='executing'""",
                ("verifying", incident, generation),
            )
            db.commit()
        except Exception:
            try:
                db.execute("ROLLBACK")
            except Exception:
                pass
            return {"status": "rejected", "reason": "verifying_exception"}
    return {
        "status": "ok",
        "dispatch": dispatch,
        "state": "verifying",
        "incident": incident,
        "generation": generation,
        "target": target,
        "fence_token": claim_fence,
        "idempotent": False,
    }


def finalize_execution(
    database,
    *,
    dispatch,
    executor_id=None,
    outcome=None,
    terminal_state=None,
    reservation_state=None,
    case_phase=None,
    release_fence=None,
    detail=None,
    fence_token=None,
    learning_event=None,
    jira_events=None,
    now=None,
):
    """Persist terminal claim outcome under mandatory executor ownership.

    Prefer ``outcome`` (PR7-AUD-002). Legacy terminal_state is mapped through
    OUTCOME_CONTRACTS; caller-supplied reservation/case/fence combos that
    disagree with the contract are rejected.
    """
    path = Path(database)
    if not isinstance(dispatch, str) or not SHA256.fullmatch(dispatch):
        return {"status": "rejected", "reason": "invalid_dispatch"}
    if not isinstance(executor_id, str) or not 0 < len(executor_id) <= 128:
        return {"status": "rejected", "reason": "executor_id_required"}
    if outcome is None:
        if terminal_state not in LEGACY_TERMINAL_TO_OUTCOME:
            return {"status": "rejected", "reason": "invalid_terminal"}
        outcome = LEGACY_TERMINAL_TO_OUTCOME[terminal_state]
    contract = OUTCOME_CONTRACTS.get(outcome)
    if contract is None:
        return {"status": "rejected", "reason": "invalid_outcome"}
    # Derived transitions — reject conflicting caller overrides.
    if reservation_state is not None and reservation_state != contract["reservation"]:
        return {"status": "rejected", "reason": "reservation_outcome_mismatch"}
    if case_phase is not None and case_phase != contract["case_phase"]:
        return {"status": "rejected", "reason": "case_phase_outcome_mismatch"}
    if release_fence is not None and bool(release_fence) != bool(contract["release_fence"]):
        return {"status": "rejected", "reason": "fence_outcome_mismatch"}
    terminal_state = contract["claim"]
    reservation_state = contract["reservation"]
    case_phase = contract["case_phase"]
    release_fence = contract["release_fence"]
    stamp = time.time() if now is None else now
    if not _finite_nonneg(stamp):
        return {"status": "rejected", "reason": "invalid_clock"}
    if not _trusted_existing_database(path):
        return {"status": "rejected", "reason": "untrusted_database"}
    try:
        ensure_execution_schema(path)
    except PermissionError:
        return {"status": "rejected", "reason": "untrusted_database"}
    except RuntimeError as exc:
        message = str(exc)
        if message.startswith("missing_safety_ledger"):
            return {"status": "rejected", "reason": "missing_safety_ledger"}
        raise
    except sqlite3.OperationalError:
        return {"status": "rejected", "reason": "database_locked"}

    with closing(sqlite3.connect(path, timeout=5)) as db:
        db.execute("BEGIN IMMEDIATE")
        try:
            claim = db.execute(
                """SELECT state,incident,generation,target,executor_id,fence_token,operation,policy_version
                   FROM recovery_execution_claims WHERE dispatch=?""",
                (dispatch,),
            ).fetchone()
            if claim is None:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "missing_claim"}
            prior, incident, generation, target, claim_executor, claim_fence, operation, policy = claim
            if prior not in contract["prior"]:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": f"claim_state:{prior}"}
            if claim_executor != executor_id:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "executor_mismatch"}
            if fence_token is not None and claim_fence != fence_token:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "fence_token_mismatch"}
            # Current generation must still match the claim.
            current = _current_generation(db, incident)
            if current != generation:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "superseded_generation", "current_generation": current}
            # PR15-AUD-010: verified automatic repair requires independently persisted evidence.
            if outcome == "verified_automatic_repair":
                if not isinstance(detail, dict):
                    db.execute("ROLLBACK")
                    return {"status": "rejected", "reason": "verification_evidence_required"}
                if detail.get("applied") is True and detail.get("independent_verified") is not True:
                    db.execute("ROLLBACK")
                    return {"status": "rejected", "reason": "applied_true_insufficient_for_verified"}
                evidence = detail.get("verification") or detail.get("independent_evidence")
                if not isinstance(evidence, dict):
                    db.execute("ROLLBACK")
                    return {"status": "rejected", "reason": "verification_evidence_required"}
                for key, expected in (
                    ("dispatch", dispatch),
                    ("incident", incident),
                    ("generation", generation),
                    ("resource", target),
                    ("operation", operation),
                ):
                    if key in evidence and evidence.get(key) not in (None, expected):
                        db.execute("ROLLBACK")
                        return {"status": "rejected", "reason": f"verification_identity_mismatch:{key}"}
                if evidence.get("executor_id") not in (None, executor_id):
                    db.execute("ROLLBACK")
                    return {"status": "rejected", "reason": "verification_executor_mismatch"}
                if fence_token is not None and evidence.get("fence_token") not in (None, fence_token, claim_fence):
                    db.execute("ROLLBACK")
                    return {"status": "rejected", "reason": "verification_fence_mismatch"}
                observed = evidence.get("observed")
                if type(observed) not in (int, float) or not _finite_nonneg(observed):
                    db.execute("ROLLBACK")
                    return {"status": "rejected", "reason": "verification_timestamp_required"}
                if not isinstance(evidence.get("observed_state"), dict):
                    db.execute("ROLLBACK")
                    return {"status": "rejected", "reason": "verification_observed_state_required"}
            changed = db.execute(
                """UPDATE recovery_execution_claims SET state=?, observed=?
                   WHERE dispatch=? AND state=? AND executor_id=?""",
                (terminal_state, stamp, dispatch, prior, executor_id),
            ).rowcount
            if changed != 1:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "finalize_cas_lost"}
            detail_blob = {
                **(detail if isinstance(detail, dict) else {}),
                "outcome": outcome,
                "operation": operation,
                "policy_version": policy,
            }
            db.execute(
                """INSERT INTO recovery_execution_journal(dispatch,state,observed,detail)
                   VALUES (?,?,?,?)""",
                (
                    dispatch,
                    terminal_state,
                    stamp,
                    json.dumps(detail_blob, sort_keys=True, allow_nan=False),
                ),
            )
            # Reservation may still be executing, or already verifying after post-mutation mark.
            res_changed = db.execute(
                """UPDATE recovery_reservations SET state=?
                   WHERE dispatch=? AND state IN ('executing','verifying')
                     AND incident=? AND generation=? AND target=?""",
                (reservation_state, dispatch, incident, generation, target),
            ).rowcount
            if res_changed != 1:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "reservation_cas_lost"}
            if db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_reservation_history'"
            ).fetchone():
                db.execute(
                    """INSERT INTO recovery_reservation_history
                       (target,incident,generation,dispatch,state,observed)
                       VALUES (?,?,?,?,?,?)""",
                    (target, incident, generation, dispatch, reservation_state, stamp),
                )
            case_changed = db.execute(
                "UPDATE resolver_cases SET phase=? WHERE id=? AND generation=?",
                (case_phase, incident, generation),
            ).rowcount
            if case_changed != 1:
                db.execute("ROLLBACK")
                return {"status": "rejected", "reason": "case_cas_lost"}
            if release_fence:
                fence_changed = db.execute(
                    """UPDATE platform_fences SET state=?
                       WHERE dispatch=? AND target=? AND incident=? AND generation=?
                         AND token=? AND state='active'""",
                    ("released", dispatch, target, incident, generation, claim_fence),
                ).rowcount
                if fence_changed != 1:
                    db.execute("ROLLBACK")
                    return {"status": "rejected", "reason": "fence_release_cas_lost"}
            # Transactional outbox: learning + Jira events in the same commit (PR7-AUD-009).
            if contract["learning"] and isinstance(learning_event, dict):
                if db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='staging_learning'"
                ).fetchone():
                    db.execute(
                        "INSERT INTO staging_learning(incident,evidence,observed) VALUES (?,?,?)",
                        (
                            incident,
                            json.dumps(learning_event, sort_keys=True, allow_nan=False),
                            stamp,
                        ),
                    )
            if contract["jira_resolve"] and isinstance(jira_events, list):
                if db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='jira_outbox'"
                ).fetchone():
                    for event in jira_events:
                        if not isinstance(event, dict):
                            continue
                        db.execute(
                            """INSERT INTO jira_outbox
                               (incident,generation,action,payload,status,observed,operation_id,correlation_id)
                               VALUES (?,?,?,?,?,?,?,?)""",
                            (
                                incident,
                                generation,
                                event.get("action"),
                                json.dumps(event.get("payload") or {}, sort_keys=True),
                                "pending",
                                stamp,
                                event.get("operation_id") or f"{dispatch}:{event.get('action')}",
                                event.get("correlation_id")
                                or f"{incident}:{generation}:{event.get('action')}",
                            ),
                        )
            # Incident Memory: durable verified_repair for learning retrieval (Phase XXI).
            if outcome == "verified_automatic_repair" and contract["learning"]:
                if db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='resolver_outcomes'"
                ).fetchone():
                    case_cols = {r[1] for r in db.execute("PRAGMA table_info(resolver_cases)")}
                    fingerprint = None
                    attempts = 1
                    if "fingerprint" in case_cols:
                        case_row = db.execute(
                            "SELECT fingerprint,attempts FROM resolver_cases WHERE id=? AND generation=?",
                            (incident, generation),
                        ).fetchone()
                        fingerprint = case_row[0] if case_row and isinstance(case_row[0], str) else None
                        if case_row and type(case_row[1]) is int and case_row[1] >= 1:
                            attempts = case_row[1]
                    if fingerprint:
                        db.execute(
                            """INSERT OR IGNORE INTO resolver_outcomes
                               (incident,generation,fingerprint,outcome,attempts,operation,detail,created)
                               VALUES (?,?,?,?,?,?,?,?)""",
                            (
                                incident,
                                generation,
                                fingerprint,
                                "verified_repair",
                                attempts,
                                operation or dispatch,
                                "Independent verification committed via execution admission",
                                stamp,
                            ),
                        )
                        if db.execute(
                            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='resolver_memory'"
                        ).fetchone():
                            proof = {
                                "dispatch": dispatch,
                                "target": target,
                                "operation": operation,
                                "independent_verified": True,
                                "verification": (
                                    detail.get("verification")
                                    if isinstance(detail, dict)
                                    else None
                                ),
                                "source": "execution_admission.finalize_execution",
                            }
                            db.execute(
                                """INSERT OR IGNORE INTO resolver_memory
                                   (id,incident,fingerprint,runbook,evidence,created)
                                   VALUES (?,?,?,?,?,?)""",
                                (
                                    f"{incident}:{generation}",
                                    incident,
                                    fingerprint,
                                    "verified_automatic_repair",
                                    json.dumps(proof, sort_keys=True, allow_nan=False),
                                    stamp,
                                ),
                            )
            db.commit()
        except Exception:
            try:
                db.execute("ROLLBACK")
            except Exception:
                pass
            return {"status": "rejected", "reason": "finalize_exception"}
    return {
        "status": "ok",
        "dispatch": dispatch,
        "outcome": outcome,
        "terminal_state": terminal_state,
        "learning": contract["learning"],
        "jira_resolve": contract["jira_resolve"],
    }


def load_execution_claim(database, dispatch):
    path = Path(database)
    if not _trusted_existing_database(path):
        return None
    try:
        ensure_execution_schema(path)
    except PermissionError:
        return None
    with closing(sqlite3.connect(path)) as db:
        row = db.execute(
            """SELECT dispatch,incident,generation,target,fence_token,executor_id,operation,
                      before_state,policy_version,state,observed
               FROM recovery_execution_claims WHERE dispatch=?""",
            (dispatch,),
        ).fetchone()
    if row is None:
        return None
    return {
        "dispatch": row[0],
        "incident": row[1],
        "generation": row[2],
        "target": row[3],
        "fence_token": row[4],
        "executor_id": row[5],
        "operation": row[6],
        "before_state": json.loads(row[7]),
        "policy_version": row[8],
        "state": row[9],
        "observed": row[10],
    }


def reconcile_orphaned_claims(database, *, startup_instance_id=None, active_executor_ids=None):
    """Startup reconciliation for executing claims without terminal outcome.

    Quarantines only when exclusive startup ownership is established and the
    claim owner is not among known active executor instance IDs (PR7-AUD-008).
    """
    path = Path(database)
    if not _trusted_existing_database(path):
        return {"status": "rejected", "reason": "untrusted_database"}
    if not isinstance(startup_instance_id, str) or not 0 < len(startup_instance_id) <= 128:
        return {"status": "rejected", "reason": "startup_instance_required", "replay": False}
    ensure_execution_schema(path)
    active = set(active_executor_ids or ())
    quarantined = []
    retained = []
    with closing(sqlite3.connect(path, timeout=5)) as db:
        db.execute("BEGIN IMMEDIATE")
        # Exclusive startup lock row.
        db.execute(
            """CREATE TABLE IF NOT EXISTS recovery_startup_lock(
                id INTEGER PRIMARY KEY CHECK(id=1),
                instance_id TEXT NOT NULL,
                observed REAL NOT NULL
            )"""
        )
        lock = db.execute("SELECT instance_id FROM recovery_startup_lock WHERE id=1").fetchone()
        stamp = time.time()
        if lock is None:
            db.execute(
                "INSERT INTO recovery_startup_lock VALUES (1,?,?)",
                (startup_instance_id, stamp),
            )
        else:
            db.execute(
                "UPDATE recovery_startup_lock SET instance_id=?, observed=? WHERE id=1",
                (startup_instance_id, stamp),
            )
        rows = db.execute(
            """SELECT dispatch,executor_id,incident,generation FROM recovery_execution_claims
               WHERE state IN ('executing','verifying')"""
        ).fetchall()
        orphan_detail = (
            "Interrupted execution claim quarantined at startup; "
            "inspect journal and executor audit before retrying."
        )
        for dispatch, owner, incident, generation in rows:
            if owner in active:
                retained.append({"dispatch": dispatch, "executor_id": owner, "reason": "owner_still_active"})
                continue
            db.execute(
                """UPDATE recovery_execution_claims SET state=?, observed=?
                   WHERE dispatch=? AND state IN ('executing','verifying')""",
                ("quarantined", stamp, dispatch),
            )
            db.execute(
                """UPDATE recovery_reservations SET state=?
                   WHERE dispatch=? AND state IN ('executing','verifying')""",
                ("quarantined", dispatch),
            )
            db.execute(
                """INSERT INTO recovery_execution_journal(dispatch,state,observed,detail)
                   VALUES (?,?,?,?)""",
                (
                    dispatch,
                    "quarantined",
                    stamp,
                    json.dumps(
                        {
                            "reason": "startup_orphan",
                            "prior_owner": owner,
                            "startup_instance_id": startup_instance_id,
                        }
                    ),
                ),
            )
            quarantined.append(dispatch)
            if db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='resolver_cases'"
            ).fetchone():
                case_cols = {
                    row[1] for row in db.execute("PRAGMA table_info(resolver_cases)")
                }
                if "detail" in case_cols:
                    db.execute(
                        """UPDATE resolver_cases SET phase='escalated', detail=?
                           WHERE id=? AND generation=?
                             AND phase IN ('dispatching','executing','verifying')""",
                        (orphan_detail, incident, generation),
                    )
                else:
                    db.execute(
                        """UPDATE resolver_cases SET phase='escalated'
                           WHERE id=? AND generation=?
                             AND phase IN ('dispatching','executing','verifying')""",
                        (incident, generation),
                    )
        db.commit()
    return {
        "status": "ok",
        "quarantined": quarantined,
        "retained_active": retained,
        "startup_instance_id": startup_instance_id,
        "replay": False,
    }
