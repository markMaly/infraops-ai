"""Fail-closed executor stop. The canonical stop cannot be bypassed by an override."""
def executor_stop_active():
    import os
    from pathlib import Path
    canonical="/run/infraops-executor/emergency-stop"
    configured=os.environ.get("INFRAOPS_EXECUTOR_STOP_FILE",canonical)
    for name in {canonical,configured}:
        try:
            path=Path(name)
            if not path.is_absolute():
                return True
            path.lstat()
            return True
        except FileNotFoundError:
            continue
        except (OSError,ValueError):
            return True
    return False


def trusted_agent_database(path):
    """Validate a private live SQLite file, its parent and existing sidecars.
    The configured agent UID is an explicit trust boundary (default executor UID).
    Ancestors must not allow untrusted rename/replacement.
    """
    import os
    import stat
    import re
    from pathlib import Path
    raw_uid=os.environ.get("INFRAOPS_AGENT_DATABASE_UID",str(os.geteuid()))
    if not re.fullmatch(r"[0-9]{1,10}",raw_uid):
        return False
    uid=int(raw_uid)
    path=Path(path)
    if not path.is_absolute() or path.resolve()!=path:
        return False
    for parent in path.parents:
        info=parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0,uid,os.geteuid()):
            return False
        # A root-owned sticky shared directory cannot replace a private child
        # owned by the trusted agent or executor.
        if info.st_mode&0o022 and not (info.st_uid==0 and info.st_mode&stat.S_ISVTX and parent!=path.parent):
            return False
    for suffix in ("","-wal","-shm","-journal"):
        candidate=Path(str(path)+suffix)
        try:
            info=candidate.lstat()
        except FileNotFoundError:
            if not suffix:
                return False
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=uid or info.st_mode&0o077 or info.st_nlink!=1:
            return False
    return True


def unified_agent_stop_active(database=None):
    """Read the durable UI stop setting directly; missing evidence denies writes.
    The agent and executor must share the same live database, not a copied snapshot.
    """
    import os
    import sqlite3
    import json
    from pathlib import Path
    from contextlib import closing
    try:
        path=Path(database if database is not None else os.environ.get("INFRAOPS_AGENT_STOP_DATABASE",""))
        if not trusted_agent_database(path):
            return True
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=1)) as db:
            rows=db.execute("SELECT data FROM resolver_settings WHERE id=1 LIMIT 2").fetchall()
        # Ambiguous settings must never be interpreted as permission to write.
        if len(rows)!=1:
            return True
        settings=json.loads(rows[0][0])
        # Exact False clears stop. Missing/invalid/unknown keeps stop engaged.
        return not isinstance(settings,dict) or settings.get("emergency_stop") is not False
    except Exception:
        return True

def unified_executor_stop_active():
    return executor_stop_active() or unified_agent_stop_active()


def physical_candidate_quarantine(db):
    """Conservative shared guard for unresolved physical claims in this database."""
    for table in ("poe_execution_claims","port_execution_claims"):
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(table,)).fetchone():
            if db.execute("SELECT 1 FROM "+table+" WHERE state IS NULL OR state NOT IN ('verified','blocked') LIMIT 1").fetchone():
                return True
    return False


def distributed_coordination_quarantine(db):
    """Until resource-bound cross-site permits exist, any central claim blocks writes.

    A central claim is not a device-local fencing token. Never infer ownership
    from an incident name or let an expired/uncertain claim release the gate.
    """
    if physical_candidate_quarantine(db):
        return True
    # Flatten-safe: upgrade chain replaces `from .x import` with `pass`. Never call
    # a shadowed globals()["quarantine"] from another embedded module.
    dns_peer_quarantine = None
    try:
        from .dns_peer_protection import quarantine as dns_peer_quarantine
    except ImportError:
        dns_peer_quarantine = None
    if dns_peer_quarantine is not None:
        if dns_peer_quarantine(db):
            return True
    elif db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='dns_recovery_reservation'"
    ).fetchone():
        # DNS ledger present but helper stripped — fail closed.
        return True
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='cross_site_coordination_claims'").fetchone():
        return False
    return db.execute("SELECT 1 FROM cross_site_coordination_claims LIMIT 1").fetchone() is not None


def executor_dispatch_fence(target,dispatch,database=None):
    """Fail closed unless the exact dispatch owns the current firing generation.

    This is an admission fence, not a remote atomic compare-and-write. Keep
    executor deduplication, target identity checks and reconciliation enabled.
    """
    import os
    import re
    import sqlite3
    import json
    from pathlib import Path
    from contextlib import closing
    if not isinstance(target,str) or not re.fullmatch(r"(?:service|docker|network|maintenance):[A-Za-z0-9_.-]{1,128}",target):
        return False
    if not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        return False
    try:
        path=Path(database if database is not None else os.environ.get("INFRAOPS_AGENT_STOP_DATABASE",""))
        if not trusted_agent_database(path):
            return False
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=1)) as db:
            db.execute("BEGIN")
            row=db.execute("SELECT data FROM resolver_settings WHERE id=1").fetchone()
            if not row:
                return False
            settings=json.loads(row[0])
            if not isinstance(settings,dict) or settings.get("emergency_stop") is not False or settings.get("auto_mode")!="full":
                return False
            # Independently enforce the multi-step quarantine, even if a legacy
            # agent or an inconsistent ledger supplied a single-target claim.
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_multi_gate'").fetchone() and db.execute("SELECT 1 FROM recovery_multi_gate LIMIT 1").fetchone():
                return False
            if distributed_coordination_quarantine(db) or forward_recovery_quarantine(db):
                return False
            claims=db.execute("""SELECT r.state,c.phase,c.grafana,c.attempts,c.operation
                FROM recovery_reservations r JOIN resolver_cases c
                ON c.id=r.incident AND c.generation=r.generation
                WHERE r.target=? AND r.dispatch=? LIMIT 2""",(target,dispatch)).fetchall()
            if claims!=[("claimed","dispatching","firing",1,None)]:
                return False
            if db.execute("SELECT 1 FROM recovery_reservations WHERE target=? AND dispatch<>? LIMIT 1",(target,dispatch)).fetchone():
                return False
            # Independently reject multiple claims for the same incident generation.
            # Older or inconsistent agent state must not bypass single-dispatch ownership.
            if db.execute("""SELECT 1 FROM recovery_reservations other
                JOIN recovery_reservations owned ON other.incident=owned.incident
                  AND other.generation=owned.generation
                WHERE owned.target=? AND owned.dispatch=? AND other.dispatch<>owned.dispatch
                LIMIT 1""",(target,dispatch)).fetchone():
                return False
            # Recheck the global network exclusion at executor admission too,
            # including claims created by older agent versions.
            if target.startswith("network:"):
                conflict=db.execute("SELECT 1 FROM recovery_reservations WHERE dispatch<>? LIMIT 1",(dispatch,)).fetchone()
            else:
                conflict=db.execute("SELECT 1 FROM recovery_reservations WHERE target LIKE 'network:%' LIMIT 1").fetchone()
            if conflict is not None:
                return False
            if target.startswith(("service:","docker:")):
                alias=target.split(":",1)[1]
                if db.execute("SELECT 1 FROM recovery_reservations WHERE dispatch<>? AND target IN (?,?) LIMIT 1",(dispatch,"service:"+alias,"docker:"+alias)).fetchone():
                    return False
            return not recovery_domain_conflict(db,target,dispatch)
    except Exception:
        return False


def recovery_domain_conflict(db,target,dispatch=None):
    """Use operator-configured failure domains from the shared agent database.
    No discovered topology or model output grants authority. A malformed policy
    blocks admission; overlapping groups are treated transitively.
    """
    import json
    import re
    tables={row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "resolver_settings" not in tables:
        return False
    rows=db.execute("SELECT data FROM resolver_settings WHERE id=1 LIMIT 2").fetchall()
    if not rows:
        return False  # Fresh installation: no configured failure domains.
    if len(rows)!=1:
        return True
    settings=json.loads(rows[0][0])
    domains=validate_recovery_failure_domains(settings.get("recovery_failure_domains",[]))
    related={target}
    while True:
        expanded=related.union(*(g for g in domains if g & related))
        if expanded==related:
            break
        related=expanded
    return any(t in related for t,d in db.execute("SELECT target,dispatch FROM recovery_reservations") if d!=dispatch)


def validate_recovery_failure_domains(groups):
    import re
    if not isinstance(groups,list) or len(groups)>64:
        raise ValueError("Invalid failure domains")
    domains=[]
    for group in groups:
        if not isinstance(group,list) or not 2<=len(group)<=64 or not all(isinstance(t,str) and re.fullmatch(r"(?:service|docker|network|maintenance):[A-Za-z0-9_.-]{1,128}",t) for t in group) or len(set(group))!=len(group):
            raise ValueError("Invalid failure domain group")
        domains.append(set(group))
    return domains


def forward_sequence_has_unresolved_claims(db,sequence_id):
    """True when a sequence still owns physical forward tokens pending operator release."""
    tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "forward_step_tokens" not in tables:
        return False
    if not db.execute("SELECT 1 FROM forward_step_tokens WHERE sequence_id=? LIMIT 1",(sequence_id,)).fetchone():
        return False
    if "forward_reconciliation" in tables:
        released=db.execute(
            "SELECT 1 FROM forward_reconciliation WHERE sequence_id=? AND disposition='operator_released' LIMIT 1",
            (sequence_id,),
        ).fetchone()
        if released:
            return False
    return True


def forward_recovery_quarantine(db,exclude_sequence=None):
    """Shared write-domain quarantine for ordinary, forward, manual and multi-step paths.

    completed sequences never quarantine.
    blocked-before-physical-claim may release the domain.
    blocked-after-physical-claim stays quarantined until verified operator release.
    Never force-unlocks; malformed ledgers fail closed at callers.
    """
    # Orphaned physical tokens are evidence of an inconsistent recovery ledger,
    # not evidence that the write domain is safe. Check even if the sequence
    # table itself was lost during an interrupted migration or restore.
    tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "forward_step_tokens" in tables:
        if "recovery_sequences" not in tables:
            return db.execute("SELECT 1 FROM forward_step_tokens LIMIT 1").fetchone() is not None
        if db.execute("""SELECT 1 FROM forward_step_tokens f
            LEFT JOIN recovery_sequences s ON s.id=f.sequence_id
            WHERE s.id IS NULL LIMIT 1""").fetchone():
            return True
    if "recovery_sequences" not in tables:
        return False
    rows=db.execute("SELECT id,state FROM recovery_sequences").fetchall()
    for sequence_id,state in rows:
        if exclude_sequence is not None and sequence_id==exclude_sequence:
            continue
        if state=="completed":
            continue
        if state=="degraded":
            # AUD-005: degraded releases the domain only when every physical claim maps to a
            # verified/observed_healthy step. Uncertain/blocked claims keep quarantine.
            if not forward_sequence_has_unresolved_claims(db,sequence_id):
                continue
            tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "recovery_sequence_steps" not in tables:
                return True
            unsafe=db.execute("""SELECT 1 FROM forward_step_tokens f
                LEFT JOIN recovery_sequence_steps s
                  ON s.sequence_id=f.sequence_id AND s.step=f.step AND s.dispatch=f.dispatch
                WHERE f.sequence_id=?
                  AND (s.state IS NULL OR s.state NOT IN ('verified','observed_healthy'))
                LIMIT 1""",(sequence_id,)).fetchone()
            if unsafe:
                return True
            continue
        if state=="blocked":
            if forward_sequence_has_unresolved_claims(db,sequence_id):
                return True
            continue
        # pending, claimed, uncertain, terminal_review, waiting_*, verified path leftovers
        return True
    return False


def executor_multi_quarantine_active():
    """Global gate for legacy/manual writes, independent of automatic dispatch."""
    import os
    import sqlite3
    from pathlib import Path
    from contextlib import closing
    try:
        path=Path(os.environ.get("INFRAOPS_AGENT_STOP_DATABASE",""))
        if not trusted_agent_database(path):
            return True
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=1)) as db:
            db.execute("BEGIN")
            if distributed_coordination_quarantine(db) or forward_recovery_quarantine(db):
                return True
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_multi_gate'").fetchone():
                return False
            return db.execute("SELECT 1 FROM recovery_multi_gate LIMIT 1").fetchone() is not None
    except Exception:
        return True


# Only typed observations and explicitly fenced writes can cross the restricted
# RPC boundary. Generic enrolled shell commands are not provably read-only.
EXECUTOR_RESTRICTED_READ_RPC = frozenset((
    "list","policy","registered_devices","ssh_host_status","docker_service_status",
    "runbook_check","routeros_topology_read","routeros_compliance_read",
    "routeros_link_read","routeros_wan_route_read","multi_repair_inventory",
    "multi_repair_audit","multi_repair_readiness","multi_repair_reconcile",
    "repair_reconciliation_inventory","repair_application_ack","forward_recovery_readiness",
))
EXECUTOR_RESTRICTED_WRITE_RPC = frozenset((
    "full_auto_service_start","full_auto_docker_start","full_auto_access_enable",
    "full_auto_poe_cycle","full_auto_port_bounce",
    "full_auto_enrolled_maintenance","propose_bound_ssh_service_restart","multi_repair","forward_recovery_step",
))
# Legacy or untyped write RPCs are never fail-open when fencing is off.
EXECUTOR_LEGACY_WRITE_RPC = frozenset((
    "incident_runbook","propose_routeros_command","propose_bound_ssh_service_restart",
    "full_auto_service_start","full_auto_docker_start","full_auto_access_enable",
    "full_auto_poe_cycle","full_auto_port_bounce",
    "full_auto_enrolled_maintenance","multi_repair","forward_recovery_step",
))

def _deployment_is_production():
    """True when INFRAOPS_DEPLOYMENT or INFRAOPS_ENV marks production/prod."""
    import os
    markers = frozenset(("production", "prod"))
    return any(
        (os.environ.get(name) or "").strip().lower() in markers
        for name in ("INFRAOPS_DEPLOYMENT", "INFRAOPS_ENV")
    )


def executor_rpc_peer_uids():
    """UIDs allowed to open propose.sock (public agent + optional extras)."""
    import os
    import re
    raw = os.environ.get("INFRAOPS_AGENT_DATABASE_UID", str(os.geteuid()))
    if not re.fullmatch(r"[0-9]{1,10}", raw):
        return frozenset()
    allowed = {int(raw)}
    extra = os.environ.get("INFRAOPS_EXECUTOR_PEER_UIDS") or ""
    for part in extra.split(","):
        part = part.strip()
        if re.fullmatch(r"[0-9]{1,10}", part):
            allowed.add(int(part))
    return frozenset(allowed)


def executor_rpc_peer_authorized(conn):
    """Authenticate Unix-socket peers via SO_PEERCRED (AUD-R3-02).

    Authorized ops still require executor_rpc_admitted / stop / fencing gates.
    """
    import socket
    import struct
    allowed = executor_rpc_peer_uids()
    if not allowed:
        return False
    try:
        so_peercred = getattr(socket, "SO_PEERCRED", 17)
        creds = conn.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", creds)
        return int(uid) in allowed
    except (OSError, ValueError, struct.error, TypeError, AttributeError):
        return False


def executor_rpc_admitted(op):
    if not isinstance(op,str):
        return False
    if op in EXECUTOR_RESTRICTED_READ_RPC:
        return True
    # Global quarantine applies even if legacy compatibility mode is enabled.
    # The multi-repair executor itself checks the exact incident/plan binding.
    if executor_multi_quarantine_active():
        return op in ("multi_repair","forward_recovery_step")
    import os
    if os.environ.get("INFRAOPS_REQUIRE_DEVICE_FENCING")=="1":
        return op in EXECUTOR_RESTRICTED_WRITE_RPC
    # Unfenced lab/compat mode must explicitly allow physical writes.
    # Production deployments never honor INFRAOPS_ALLOW_UNFENCED_WRITES (fail closed).
    if op in EXECUTOR_LEGACY_WRITE_RPC or op.startswith("propose_") or op.startswith("full_auto_"):
        if _deployment_is_production():
            return False
        return os.environ.get("INFRAOPS_ALLOW_UNFENCED_WRITES")=="1"
    return True


# Emergency stop is independent of the compatibility and quarantine admission
# gates. Only explicitly typed observations and reconciliation acknowledgments
# may proceed while physical writes are stopped.
def executor_distributed_quarantine_active():
    import os
    import sqlite3
    from pathlib import Path
    from contextlib import closing
    try:
        path=Path(os.environ.get("INFRAOPS_AGENT_STOP_DATABASE",""))
        if not trusted_agent_database(path):
            return True
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=1)) as db:
            db.execute("BEGIN")
            return distributed_coordination_quarantine(db)
    except Exception:
        return True


def executor_rpc_stop_admitted(op):
    if not isinstance(op,str):
        return False
    if op in EXECUTOR_RESTRICTED_READ_RPC:
        return True
    try:
        return unified_executor_stop_active() is False and not executor_distributed_quarantine_active()
    except Exception:
        return False
