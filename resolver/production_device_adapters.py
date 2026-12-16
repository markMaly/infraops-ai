"""Opt-in host-side write fencing for enrolled service and Docker operations."""
import json
import math
import os
import re
import socket
import sqlite3
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from contextlib import closing
from .executor_guard import trusted_agent_database,forward_recovery_quarantine,distributed_coordination_quarantine,executor_stop_active

# Typed mutation outcomes (aligned with software_rollback_contracts.MUTATION_OUTCOMES).
MUTATION_OUTCOMES = frozenset({
    "rejected_before_dispatch",
    "confirmed_not_applied",
    "confirmed_applied",
    "no_op",
    "replay_detected",
    "uncertain",
    "invalid_response",
    "verification_failed",
})
EVIDENCE_FRESH_SECONDS = 30
MAX_DEPENDENCY_INVENTORY = 64
# Local observation protocols can prove management independence. Bare TCP/HTTP
# reachability alone cannot — those require an explicit management-plane marker.
MANAGEMENT_LOCAL_PROTOCOLS = frozenset({"systemd", "docker"})
_CONTAINER_ID = re.compile(r"^[a-f0-9]{64}$")
_UNIT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,79}\.service$")
_SHA256 = re.compile(r"^[a-f0-9]{64}$")
_GIT_SHA = re.compile(r"^[a-f0-9]{40}$")

def production_fence_required():
    return os.environ.get("INFRAOPS_REQUIRE_DEVICE_FENCING")=="1"


def _load_authorize_transport_write():
    # Prefer flattened globals first: upgrade flatteners replace package-relative
    # imports with ``pass``, which must not leave a dangling name reference.
    fn = globals().get("authorize_transport_write")
    if fn is not None:
        return fn
    try:
        from .recovery_authority import authorize_transport_write as fn
    except ImportError as exc:
        raise RuntimeError("recovery_authority_missing") from exc
    return fn


def _load_execution_admission():
    claim = globals().get("claim_execution")
    finalize = globals().get("finalize_execution")
    if claim is not None and finalize is not None:
        return claim, finalize
    try:
        from . import execution_admission as admission
        return admission.claim_execution, admission.finalize_execution
    except ImportError as exc:
        raise RuntimeError("execution_admission_missing") from exc


def _load_mark_execution_verifying():
    mark = globals().get("mark_execution_verifying")
    if mark is not None:
        return mark
    try:
        from .execution_admission import mark_execution_verifying as mark
    except ImportError as exc:
        raise RuntimeError("execution_admission_missing") from exc
    return mark


def _production_write_verified(final):
    """True only for durable verified_automatic_repair — never applied-alone."""
    return (
        isinstance(final, dict)
        and final.get("status") == "ok"
        and final.get("outcome") == "verified_automatic_repair"
    )


def _mark_claim_verifying(claim, *, fence_token, mutation):
    """Durable verification-pending transition after confirmed apply."""
    if not isinstance(claim, dict) or claim.get("status") != "claimed":
        return {"status": "skipped"}
    if not isinstance(mutation, dict) or mutation.get("outcome") != "confirmed_applied":
        return {"status": "skipped"}
    mark = _load_mark_execution_verifying()
    database = Path(os.environ.get("INFRAOPS_AGENT_STOP_DATABASE", ""))
    return mark(
        database,
        dispatch=claim["dispatch"],
        executor_id=claim["executor_id"],
        fence_token=fence_token,
        detail={"mutation": mutation, "source": "production_device_adapters"},
    )


def _reservation_for_dispatch(dispatch, target):
    path = Path(os.environ.get("INFRAOPS_AGENT_STOP_DATABASE", ""))
    if not trusted_agent_database(path):
        return None
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
        row = db.execute(
            """SELECT incident,generation,state FROM recovery_reservations
               WHERE dispatch=? AND target=?""",
            (dispatch, target),
        ).fetchone()
    if row is None:
        return None
    return {"incident": row[0], "generation": row[1], "state": row[2], "database": str(path)}


def _claim_before_production_write(*, dispatch, target, fence_token, operation, before_state):
    """Mandatory execution ownership on the production write path (Phase VIII)."""
    claim_execution, _finalize = _load_execution_admission()
    meta = _reservation_for_dispatch(dispatch, target)
    if meta is None:
        return {"status": "rejected", "reason": "missing_reservation", "writes": 0}
    executor_id = os.environ.get("INFRAOPS_EXECUTOR_ID") or f"production-executor:{os.getpid()}"
    return claim_execution(
        meta["database"],
        dispatch=dispatch,
        incident=meta["incident"],
        generation=meta["generation"],
        target=target,
        fence_token=fence_token,
        operation=operation,
        before_state=before_state,
        executor_id=executor_id,
    )


def _typed_from_helper(raw, *, before=None, after=None, dispatched=False):
    """Map helper/transport replies to typed mutation outcomes without inventing certainty."""
    if raw is None and dispatched:
        return {"outcome": "uncertain", "detail": "lost_response", "observed": after or before}
    if raw is None:
        return {"outcome": "rejected_before_dispatch", "detail": "not_dispatched", "observed": before}
    if raw is True or raw == "applied":
        return {"outcome": "confirmed_applied", "detail": None, "observed": after or before}
    if raw == "duplicate":
        return {"outcome": "replay_detected", "detail": "duplicate", "observed": after or before}
    if raw in ("blocked", "identity_conflict"):
        return {"outcome": "confirmed_not_applied", "detail": str(raw), "observed": before}
    if raw is False and not dispatched:
        return {"outcome": "rejected_before_dispatch", "detail": "boolean_false_pre_dispatch", "observed": before}
    if raw is False:
        # False after dispatch is not proof of zero writes.
        return {"outcome": "uncertain", "detail": "boolean_false_not_proof", "observed": after or before}
    if isinstance(raw, dict) and raw.get("outcome") in MUTATION_OUTCOMES:
        return {
            "outcome": raw["outcome"],
            "detail": raw.get("detail"),
            "observed": raw.get("observed") or after or before,
        }
    return {"outcome": "invalid_response", "detail": type(raw).__name__, "observed": after or before}


def _independent_verification_evidence(claim, *, observed_state, fence_token, now=None):
    """Build finalize-grade independent verification evidence (fail-closed fields)."""
    stamp = time.time() if now is None else float(now)
    if not isinstance(claim, dict) or not isinstance(observed_state, dict):
        raise ValueError("verification_identity_required")
    return {
        "dispatch": claim.get("dispatch"),
        "incident": claim.get("incident"),
        "generation": claim.get("generation"),
        "resource": claim.get("target"),
        "operation": claim.get("operation"),
        "executor_id": claim.get("executor_id"),
        "fence_token": fence_token,
        "observed": stamp,
        "observed_state": observed_state,
        "ok": True,
        "source": "independent_observe",
    }


def _evaluate_independent_verify(claim, *, verify, fence_token, applied, attempts=5, delay_s=0.05):
    """Run optional independent verify after a confirmed helper apply.

    Retries briefly: post-write observe can lag the helper's applied ack
    (hermetic state flush / remote systemd settle) and must not leave the
    claim stuck in verifying when a later observe would pass.
    """
    if applied is not True or not callable(verify):
        return False, None, None, None
    last_fail = {
        "ok": False,
        "reason": "independent_verify_failed",
        "observed": time.time(),
        "observed_state": {},
    }
    retries = max(1, int(attempts))
    for attempt in range(retries):
        try:
            observed = verify()
        except Exception as exc:
            last_fail = {
                "ok": False,
                "reason": f"verify_error:{type(exc).__name__}",
                "observed": time.time(),
                "observed_state": {},
            }
            if attempt + 1 < retries:
                time.sleep(delay_s * (attempt + 1))
            continue
        if observed is True:
            evidence = _independent_verification_evidence(
                claim, observed_state={"verified": True}, fence_token=fence_token
            )
        elif (
            isinstance(observed, dict)
            and observed.get("ok") is True
            and isinstance(observed.get("observed_state"), dict)
        ):
            evidence = _independent_verification_evidence(
                claim, observed_state=observed["observed_state"], fence_token=fence_token
            )
        elif isinstance(observed, dict) and (
            observed.get("ActiveState") == "active"
            or observed.get("State") == "running"
            or observed.get("healthy") is True
        ):
            evidence = _independent_verification_evidence(
                claim, observed_state=observed, fence_token=fence_token
            )
        else:
            last_fail = {
                "ok": False,
                "reason": "independent_verify_failed",
                "observed": time.time(),
                "observed_state": observed if isinstance(observed, dict) else {},
            }
            if attempt + 1 < retries:
                time.sleep(delay_s * (attempt + 1))
            continue
        learning_event = {
            "kind": "verified_automatic_repair",
            "dispatch": claim.get("dispatch"),
            "target": claim.get("target"),
            "operation": claim.get("operation"),
            "verification": evidence,
        }
        jira_events = [
            {
                "action": "resolve",
                "payload": {
                    "dispatch": claim.get("dispatch"),
                    "outcome": "verified_automatic_repair",
                    "verification": evidence,
                },
                "operation_id": f"{claim.get('dispatch')}:resolve",
                "correlation_id": f"{claim.get('incident')}:{claim.get('generation')}:resolve",
            }
        ]
        return True, evidence, learning_event, jira_events
    return False, last_fail, None, None


def _finalize_production_write_retrying(claim, *, attempts=8, delay_s=0.05, **kwargs):
    """Finalize after mutation; retry transient SQLite lock / finalize exceptions.

    After mark_execution_verifying, a failed finalize leaves the claim stuck in
    verifying while the case escalates as blocked/ambiguous (webhook E2E flake).
    """
    final = {"status": "rejected", "reason": "finalize_not_attempted"}
    retries = max(1, int(attempts))
    for attempt in range(retries):
        final = _finalize_production_write(claim, **kwargs)
        if isinstance(final, dict) and final.get("status") == "ok":
            return final
        reason = final.get("reason") if isinstance(final, dict) else None
        if reason not in ("database_locked", "finalize_exception"):
            return final
        if attempt + 1 < retries:
            time.sleep(delay_s * (attempt + 1))
    return final


def _finalize_production_write(
    claim,
    *,
    applied=None,
    fence_token,
    dispatched=False,
    independent_verified=False,
    verification=None,
    mutation=None,
    learning_event=None,
    jira_events=None,
):
    """Finalize after a production write attempt.

    Once an external dispatch may have mutated the target, uncertain evidence
    must quarantine — never silently resolve as a clean failure.
    applied=True alone never establishes verified_automatic_repair.
    """
    _claim_execution, finalize_execution = _load_execution_admission()
    if not isinstance(claim, dict) or claim.get("status") != "claimed":
        return {"status": "skipped"}
    database = Path(os.environ.get("INFRAOPS_AGENT_STOP_DATABASE", ""))
    typed = mutation if isinstance(mutation, dict) and mutation.get("outcome") in MUTATION_OUTCOMES else _typed_from_helper(
        applied, dispatched=dispatched
    )
    if (
        typed["outcome"] == "confirmed_applied"
        and independent_verified is True
        and isinstance(verification, dict)
    ):
        outcome = "verified_automatic_repair"
    elif typed["outcome"] == "confirmed_applied":
        outcome = "ambiguous_mutation"
    elif typed["outcome"] in ("rejected_before_dispatch", "confirmed_not_applied", "no_op") and dispatched is not True:
        outcome = "failed"
    elif typed["outcome"] == "replay_detected" and dispatched is not True:
        outcome = "replay_blocked"
    else:
        outcome = "ambiguous_mutation"
    return finalize_execution(
        database,
        dispatch=claim["dispatch"],
        outcome=outcome,
        executor_id=claim["executor_id"],
        fence_token=fence_token,
        learning_event=learning_event if outcome == "verified_automatic_repair" else None,
        jira_events=jira_events if outcome == "verified_automatic_repair" else None,
        detail={
            "applied": applied,
            "dispatched": dispatched is True,
            "independent_verified": independent_verified is True,
            "verification": verification,
            "mutation": typed,
            "source": "production_device_adapters",
        },
    )

def production_dispatch_token(target,dispatch,*,forward_only=False):
    """Read the exact durable claimed history event; never mint a token from RPC.

    Ordinary single-target writes and forward recovery tokens are isolated
    domains. An ordinary write must never consume a forward_step_tokens row,
    and a forward write must never consume a recovery_reservations claim.
    """
    if executor_stop_active():
        raise ValueError("Executor emergency stop active")
    path=Path(os.environ.get("INFRAOPS_AGENT_STOP_DATABASE",""))
    if not trusted_agent_database(path):
        raise ValueError("Untrusted dispatch ledger")
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=1)) as db:
        # All token ownership and quarantine checks share one SQLite snapshot.
        db.execute("BEGIN")
        if distributed_coordination_quarantine(db):
            raise ValueError("Distributed coordination quarantine active")
        if forward_only:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='forward_step_tokens'").fetchone():
                raise ValueError("Missing or ambiguous token")
            owner=db.execute("SELECT sequence_id FROM forward_step_tokens WHERE target=? AND dispatch=? LIMIT 2",(target,dispatch)).fetchall()
            if len(owner)!=1:
                raise ValueError("Missing or ambiguous token")
            # Shared quarantine predicate across ordinary/forward/manual/multi-step.
            if forward_recovery_quarantine(db,exclude_sequence=owner[0][0]):
                raise ValueError("Missing or ambiguous token")
            # BUG-223: bind exact logical step → physical target mapping and start-only operation.
            rows=db.execute("""SELECT h.seq FROM forward_step_tokens f
                JOIN recovery_sequence_steps s ON s.sequence_id=f.sequence_id AND s.step=f.step AND s.dispatch=f.dispatch
                JOIN recovery_sequences p ON p.id=f.sequence_id AND p.next_step=f.step
                JOIN forward_sequence_bindings b ON b.sequence_id=p.id
                JOIN resolver_cases c ON c.id=b.incident AND c.generation=b.generation
                JOIN resolver_settings settings ON settings.id=1
                JOIN recovery_reservation_history h ON h.seq=f.token AND h.target=f.target AND h.dispatch=f.dispatch
                WHERE f.target=? AND f.dispatch=? AND p.state='claimed' AND s.state='claimed'
                AND h.state='forward_claimed' AND h.incident=b.incident AND h.generation=b.generation
                AND c.phase='dispatching' AND c.grafana='firing' AND c.attempts=1 AND c.operation IS NULL
                AND json_type(settings.data,'$.emergency_stop')='false'
                AND json_extract(settings.data,'$.auto_mode')='full'
                AND typeof(f.logical_step)='text' AND length(f.logical_step)>0
                AND json_extract(b.targets,'$.'||f.logical_step)=f.target
                AND COALESCE(f.operation,'')='start'
                AND NOT EXISTS (SELECT 1 FROM recovery_reservations)
                AND NOT EXISTS (SELECT 1 FROM recovery_multi_gate)
                LIMIT 2""",(target,dispatch)).fetchall()
        else:
            # Ordinary tokens must re-validate live case/stop/auto_mode like forward tokens.
            # Manual bound-service approvals mint while awaiting_approval with operation set.
            if forward_recovery_quarantine(db):
                raise ValueError("Missing or ambiguous token")
            rows=db.execute("""SELECT h.seq FROM recovery_reservation_history h
                JOIN recovery_reservations r ON h.target=r.target AND h.dispatch=r.dispatch
                AND h.incident=r.incident AND h.generation=r.generation
                JOIN resolver_cases c ON c.id=r.incident AND c.generation=r.generation
                JOIN resolver_settings settings ON settings.id=1
                WHERE h.target=? AND h.dispatch=? AND h.state='claimed' AND r.state='claimed'
                AND c.grafana='firing' AND c.attempts=1
                AND (
                    (c.phase='dispatching' AND c.operation IS NULL AND json_extract(settings.data,'$.auto_mode')='full')
                    OR (c.phase='awaiting_approval' AND c.operation=h.dispatch AND json_extract(settings.data,'$.auto_mode') IN ('safe','full'))
                )
                AND json_type(settings.data,'$.emergency_stop')='false'
                AND NOT EXISTS (SELECT 1 FROM recovery_multi_gate)
                LIMIT 2""",(target,dispatch)).fetchall()
    if len(rows)!=1 or type(rows[0][0]) is not int or not 1<=rows[0][0]<2**63:
        raise ValueError("Missing or ambiguous token")
    return rows[0][0]

def forward_step_token_authorized(target,dispatch):
    """Authorize only the exact enrolled forward step; package-safe (no flatten)."""
    if os.environ.get("INFRAOPS_EXECUTOR_FORWARD_RECOVERY")!="1" or os.environ.get("INFRAOPS_REQUIRE_DEVICE_FENCING")!="1":
        return False
    try:
        return production_dispatch_token(target,dispatch,forward_only=True)>0
    except Exception:
        return False

def _finite_fresh(observed, *, now):
    return (
        type(observed) in (int, float)
        and math.isfinite(observed)
        and observed >= 0
        and -5 <= now - float(observed) <= EVIDENCE_FRESH_SECONDS
    )


def _run_tcp_probe(endpoint, *, timeout=2.0):
    if not isinstance(endpoint, str) or ":" not in endpoint:
        raise ValueError("invalid_tcp_endpoint")
    host, _, port_s = endpoint.rpartition(":")
    port = int(port_s)
    if not host or not (1 <= port <= 65535):
        raise ValueError("invalid_tcp_endpoint")
    with socket.create_connection((host, port), timeout=timeout):
        return {"reachable": True, "endpoint": endpoint, "protocol": "tcp"}


def _run_http_probe(endpoint, *, expected_status=200, timeout=2.0):
    if not isinstance(endpoint, str) or not endpoint.startswith(("http://", "https://")):
        raise ValueError("invalid_http_endpoint")
    req = urllib.request.Request(endpoint, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        status = int(getattr(resp, "status", 0) or 0)
        body = resp.read(256)
    return {
        "reachable": True,
        "endpoint": endpoint,
        "protocol": "http",
        "status": status,
        "expected_status": expected_status,
        "matched": status == int(expected_status),
        "body_prefix_len": len(body),
    }


def _run_systemd_probe(unit, *, runner=None):
    if not isinstance(unit, str) or not _UNIT.fullmatch(unit):
        raise ValueError("invalid_unit")
    run = runner or (
        lambda argv: subprocess.run(
            argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=8, check=True
        ).stdout
    )
    raw = run(
        [
            "/usr/bin/systemctl",
            "show",
            "--property=Id,ActiveState,SubState,InvocationID,UnitFileState",
            "--",
            unit,
        ]
    )
    fields = {}
    for line in str(raw).splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            fields[key] = value
    return {
        "protocol": "systemd",
        "unit": unit,
        "Id": fields.get("Id") or unit,
        "ActiveState": fields.get("ActiveState"),
        "SubState": fields.get("SubState"),
        "InvocationID": fields.get("InvocationID") or "",
        "UnitFileState": fields.get("UnitFileState"),
    }


def observe_docker_container(ident, *, name=None, runner=None):
    """Trusted Docker observation for before-state / management probes."""
    if not isinstance(ident, str) or not _CONTAINER_ID.fullmatch(ident):
        raise ValueError("invalid_container_id")
    run = runner or (
        lambda argv: subprocess.run(
            argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=8, check=True
        ).stdout
    )
    fmt = "{{.Id}}\n{{.State.Status}}\n{{.State.StartedAt}}\n{{.HostConfig.RestartPolicy.Name}}\n{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}\n{{.Name}}"
    raw = run(
        ["/usr/bin/docker", "inspect", "--type", "container", "--format", fmt, "--", ident]
    )
    lines = str(raw).splitlines()
    if len(lines) < 6:
        raise ValueError("docker_inspect_incomplete")
    observed_id = lines[0].removeprefix("sha256:")
    if len(observed_id) >= 64:
        observed_id = observed_id[:64]
    if observed_id != ident:
        raise ValueError("docker_identity_mismatch")
    return {
        "Id": ident,
        "State": lines[1],
        "StartedAt": lines[2],
        "RestartPolicy": lines[3],
        "Health": lines[4],
        "Name": (lines[5] or "").lstrip("/") or name,
        "protocol": "docker",
    }


def _probe_one(spec, *, now, default_device, runners=None):
    """Execute one configured dependency/management probe. Never invents success."""
    runners = runners or {}
    if not isinstance(spec, dict):
        return {"ok": False, "reason": "invalid_probe_spec", "observed": now, "source": "unverified", "device": default_device}
    protocol = spec.get("protocol")
    device = spec.get("device") if isinstance(spec.get("device"), str) else default_device
    dependency_id = spec.get("id") if isinstance(spec.get("id"), str) else None
    endpoint = spec.get("endpoint")
    expected = spec.get("expected") if isinstance(spec.get("expected"), dict) else {}
    custom = runners.get(protocol) or runners.get("probe")
    try:
        if callable(custom):
            result = custom(spec)
        elif protocol == "tcp":
            result = _run_tcp_probe(endpoint)
        elif protocol == "http":
            result = _run_http_probe(endpoint, expected_status=expected.get("status", 200))
        elif protocol == "systemd":
            result = _run_systemd_probe(endpoint or spec.get("unit"), runner=runners.get("systemd"))
        elif protocol == "docker":
            ident = spec.get("container_id") or endpoint
            result = observe_docker_container(ident, name=spec.get("name"), runner=runners.get("docker"))
        else:
            return {
                "ok": False,
                "reason": "unknown_protocol",
                "observed": now,
                "source": "unverified",
                "device": device,
                "dependency_id": dependency_id,
                "protocol": protocol,
            }
        if not isinstance(result, dict):
            raise ValueError("probe_non_dict")
        stamp = result.get("observed", now)
        if not _finite_fresh(stamp, now=now):
            return {
                "ok": False,
                "reason": "stale_or_invalid_observation",
                "observed": stamp if type(stamp) in (int, float) else now,
                "source": "unverified",
                "device": device,
                "dependency_id": dependency_id,
                "protocol": protocol,
            }
        # Protocol-specific expected checks.
        ok = False
        if protocol == "tcp":
            ok = result.get("reachable") is True
        elif protocol == "http":
            ok = result.get("matched") is True
        elif protocol == "systemd":
            want = expected.get("ActiveState", "active")
            ok = result.get("ActiveState") == want
            if expected.get("Id") and result.get("Id") != expected["Id"]:
                ok = False
        elif protocol == "docker":
            want_state = expected.get("State", "running")
            ok = result.get("State") == want_state and result.get("Id") == (spec.get("container_id") or endpoint)
        elif callable(custom):
            ok = result.get("ok") is True or result.get("healthy") is True
        source = result.get("source") if result.get("source") in (
            "local_reader", "trusted_probe", "staging_probe", "recovery_target_observe"
        ) else ("trusted_probe" if protocol in ("tcp", "http") else "local_reader")
        return {
            "ok": ok is True,
            "independent": result.get("independent") if "independent" in result else (protocol in ("tcp", "http")),
            "observed": float(stamp),
            "source": source,
            "device": device,
            "dependency_id": dependency_id,
            "protocol": protocol,
            "endpoint": endpoint,
            "probe": {k: result[k] for k in result if k not in ("source",)},
            "reason": None if ok else "probe_expectation_failed",
        }
    except Exception as exc:
        return {
            "ok": False,
            "reason": f"probe_error:{type(exc).__name__}",
            "observed": now,
            "source": "unverified",
            "device": device,
            "dependency_id": dependency_id,
            "protocol": protocol,
            "endpoint": endpoint,
        }


def _authority_evidence(config, *, device="local", now=None, runners=None):
    """Build management/dependency evidence from actual probes — never config flags alone.

    Missing inventory / failed / unknown dependencies remain fail-closed (ok=False).
    Healthy verified dependencies set ok=True. Management independence requires a
    successful management-path observation that recovery will not disrupt.
    """
    stamp = time.time() if now is None else float(now)
    if not math.isfinite(stamp) or stamp < 0:
        stamp = time.time()
    cfg = config if isinstance(config, dict) else {}
    runners = runners or {}
    if callable(cfg.get("authority_probe_runner")):
        runners = {**runners, "probe": cfg["authority_probe_runner"]}

    # --- Management path (actual observation) ---
    management_spec = cfg.get("management")
    if not isinstance(management_spec, dict):
        # Legacy flag is inventory metadata only — never observation evidence.
        management_spec = {
            "device": device,
            "protocol": cfg.get("management_protocol"),
            "endpoint": cfg.get("management_endpoint"),
            "expected": cfg.get("management_expected") if isinstance(cfg.get("management_expected"), dict) else {},
            "recovery_may_disrupt": cfg.get("recovery_may_disrupt") is True,
        }
    if not management_spec.get("protocol") or not (management_spec.get("endpoint") or management_spec.get("unit") or management_spec.get("container_id")):
        management = {
            "independent": False,
            "observed": stamp,
            "source": "unverified",
            "device": device,
            "reason": "management_probe_required",
        }
    else:
        mgmt_probe = _probe_one(
            {**management_spec, "id": management_spec.get("id") or "management", "device": management_spec.get("device") or device},
            now=stamp,
            default_device=device,
            runners=runners,
        )
        disrupt = management_spec.get("recovery_may_disrupt") is True
        protocol = mgmt_probe.get("protocol")
        source = mgmt_probe.get("source")
        trusted_source = source in (
            "local_reader",
            "trusted_probe",
            "staging_probe",
            "recovery_target_observe",
        )
        independent = False
        reason = mgmt_probe.get("reason") or "management_not_independent"
        if disrupt:
            reason = "recovery_may_disrupt"
        elif mgmt_probe.get("ok") is not True or not trusted_source:
            reason = mgmt_probe.get("reason") or "management_probe_failed"
        elif protocol in MANAGEMENT_LOCAL_PROTOCOLS:
            # Local systemd/docker observation proves an independent path when
            # the probe already succeeded with trusted provenance.
            independent = True
            reason = None
        elif protocol in ("tcp", "http") and management_spec.get("management_plane") is True:
            # Reachability alone is insufficient — require explicit plane + identity.
            expected_identity = management_spec.get("expected_identity") or management_spec.get("device") or device
            probe_body = mgmt_probe.get("probe") if isinstance(mgmt_probe.get("probe"), dict) else {}
            observed_identity = (
                probe_body.get("device_identity")
                or probe_body.get("device")
                or management_spec.get("device")
                or mgmt_probe.get("device")
            )
            if observed_identity == expected_identity and mgmt_probe.get("independent") is not False:
                independent = True
                reason = None
            else:
                reason = "management_identity_mismatch"
        else:
            reason = "management_plane_evidence_required"
        management = {
            "independent": independent,
            "observed": mgmt_probe.get("observed", stamp),
            "source": source if independent else "unverified",
            "device": mgmt_probe.get("device") or device,
            "reason": reason,
            "protocol": protocol,
            "endpoint": mgmt_probe.get("endpoint"),
            "recovery_may_disrupt": disrupt,
            "management_plane": management_spec.get("management_plane") is True,
            "probe": mgmt_probe.get("probe"),
        }

    # --- Dependency inventory (trusted configured list) ---
    inventory = cfg.get("dependencies")
    if inventory is None:
        dependency = {
            "ok": False,
            "observed": stamp,
            "source": "unverified",
            "device": device,
            "reason": "dependency_inventory_required",
        }
        return management, dependency
    if not isinstance(inventory, list):
        dependency = {
            "ok": False,
            "observed": stamp,
            "source": "unverified",
            "device": device,
            "reason": "invalid_dependency_inventory",
        }
        return management, dependency
    if len(inventory) == 0:
        # Empty inventory is only valid when the contract explicitly declares none.
        if cfg.get("dependencies_declared_empty") is not True:
            dependency = {
                "ok": False,
                "observed": stamp,
                "source": "unverified",
                "device": device,
                "reason": "dependency_inventory_empty_undeclared",
            }
            return management, dependency
        dependency = {
            "ok": True,
            "observed": stamp,
            "source": "local_reader",
            "device": device,
            "reason": None,
            "dependencies": [],
            "graph": {"required": 0, "healthy": 0},
        }
        return management, dependency
    if len(inventory) > MAX_DEPENDENCY_INVENTORY:
        dependency = {
            "ok": False,
            "observed": stamp,
            "source": "unverified",
            "device": device,
            "reason": "dependency_inventory_oversized",
            "graph": {"required": len(inventory), "healthy": 0, "failed": len(inventory), "max": MAX_DEPENDENCY_INVENTORY},
        }
        return management, dependency

    seen_ids = set()
    results = []
    for spec in inventory:
        if not isinstance(spec, dict):
            dependency = {
                "ok": False,
                "observed": stamp,
                "source": "unverified",
                "device": device,
                "reason": "invalid_dependency_spec",
            }
            return management, dependency
        dep_id = spec.get("id")
        if not isinstance(dep_id, str) or not dep_id:
            dependency = {
                "ok": False,
                "observed": stamp,
                "source": "unverified",
                "device": device,
                "reason": "dependency_id_required",
            }
            return management, dependency
        if dep_id in seen_ids:
            dependency = {
                "ok": False,
                "observed": stamp,
                "source": "unverified",
                "device": device,
                "reason": "dependency_id_duplicate",
            }
            return management, dependency
        seen_ids.add(dep_id)
        results.append(_probe_one(spec, now=stamp, default_device=device, runners=runners))
    healthy = [r for r in results if r.get("ok") is True and _finite_fresh(r.get("observed"), now=stamp)]
    failed = [r for r in results if r not in healthy]
    all_ok = len(failed) == 0 and len(healthy) == len(results) and len(results) > 0
    observed = min(float(r["observed"]) for r in healthy) if healthy else stamp
    # Prefer trusted_probe when any dependency used network evidence.
    source = "trusted_probe"
    if all_ok and all(r.get("source") == "local_reader" for r in healthy):
        source = "local_reader"
    dependency = {
        "ok": all_ok,
        "observed": observed if all_ok else stamp,
        "source": source if all_ok else "unverified",
        "device": device,
        "reason": None if all_ok else (failed[0].get("reason") if failed else "dependency_unhealthy"),
        "dependencies": [
            {
                "id": r.get("dependency_id"),
                "device": r.get("device"),
                "protocol": r.get("protocol"),
                "ok": r.get("ok") is True,
                "reason": r.get("reason"),
            }
            for r in results
        ],
        "graph": {"required": len(results), "healthy": len(healthy), "failed": len(failed)},
    }
    return management, dependency


def _require_enrollment_if_configured(config, *, target, operation, device_id, resource_id):
    """Mandatory production enrollment gate (fail-closed when unconfigured).

    Read-only diagnostics never call this. Missing enrollment DB, release commit,
    contract digest, or active matching enrollment denies the mutation.
    """
    cfg = config if isinstance(config, dict) else {}
    db = cfg.get("enrollment_database")
    if not db:
        return {"allowed": False, "reason": "enrollment_database_required"}
    release = cfg.get("release_commit_sha")
    contract = cfg.get("contract_sha256")
    if not isinstance(release, str) or not _GIT_SHA.fullmatch(release):
        return {"allowed": False, "reason": "release_commit_sha_required"}
    if not isinstance(contract, str) or not _SHA256.fullmatch(contract):
        return {"allowed": False, "reason": "contract_sha256_required"}
    # Prefer flattened globals first (upgrade flattener replaces package imports).
    require_fn = globals().get("require_execution_enrollment")
    if require_fn is None:
        try:
            from .enrollment_lifecycle import require_execution_enrollment as require_fn
        except ImportError:
            return {"allowed": False, "reason": "enrollment_module_missing"}
    result = require_fn(
        db,
        target=str(cfg.get("enrollment_target") or target),
        version=str(cfg.get("enrollment_version") or "v1"),
        resource_id=str(resource_id),
        operation=str(operation),
        device_id=str(device_id),
        release_commit_sha=release,
        contract_sha256=contract,
    )
    if result.get("allowed") is not True:
        return result
    artifact = result.get("artifact_sha256")
    if not isinstance(artifact, str) or not _SHA256.fullmatch(artifact):
        return {"allowed": False, "reason": "artifact_digest_required", "enrollment_id": result.get("enrollment_id")}
    expected_artifact = cfg.get("artifact_sha256")
    if expected_artifact is not None and expected_artifact != artifact:
        return {"allowed": False, "reason": "artifact_digest_mismatch", "enrollment_id": result.get("enrollment_id")}
    return result


def production_service_write(config,device,unit,action,dispatch,before,ssh,*,forward=False,verify=None):
    if config.get("device_fencing")!="host-helper-v1":
        return False
    # BUG-223: forward recovery tokens authorize start only — never restart.
    allowed_actions=("start",) if forward else ("start","restart")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,79}\.service",unit) or action not in allowed_actions or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        return False
    state=before.get("ActiveState")
    invocation=before.get("InvocationID")
    # Empty InvocationID must never fence a write; identity must be a non-empty bounded token.
    if state not in ("active","inactive","failed") or not isinstance(invocation,str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}",invocation):
        return False
    target="service:"+device
    enrolled=_require_enrollment_if_configured(
        config, target=target, operation=action, device_id=device, resource_id=unit
    )
    if enrolled.get("allowed") is not True:
        return False
    token=production_dispatch_token(target,dispatch,forward_only=forward)
    # Immediate pre-write Emergency Stop and unified authority boundary.
    if executor_stop_active():
        return False
    authorize_transport_write=_load_authorize_transport_write()
    management,dependency=_authority_evidence(config, device=device)
    path_id="systemd.service_start" if action=="start" else "systemd.service_restart"
    decision=authorize_transport_write(
        path_id=path_id,
        operation_class="automatic",
        dispatch=dispatch,
        target=target,
        before_state=before,
        operation=action,
        platform_fence_token=token,
        management_evidence=management,
        dependency_evidence=dependency,
        enrolled_operations=allowed_actions,
        exclude_forward_sequence=None,
    )
    if decision.get("allowed") is not True:
        return False
    if executor_stop_active():
        return False
    claim=_claim_before_production_write(
        dispatch=dispatch,
        target=target,
        fence_token=token,
        operation=action,
        before_state=before,
    )
    if claim.get("status")!="claimed":
        return False
    applied=None
    dispatched=False
    helper_raw=None
    after=None
    try:
        if executor_stop_active():
            applied=False
            helper_raw="blocked"
        else:
            dispatched=True
            code,raw=ssh(config,"sudo -n /usr/local/sbin/infraops-device-write systemd "+unit+" "+action+" "+str(token)+" "+dispatch+" "+state+":"+invocation)
            helper_raw=raw
            applied=(code==0 and raw=="applied")
            if applied is True:
                # Fresh post-write observe for mutation journal (never invent after-state).
                try:
                    show_code, show_out = ssh(
                        config,
                        "systemctl show --no-pager -p LoadState -p ActiveState -p SubState -p InvocationID "
                        + unit,
                    )
                    if show_code == 0 and isinstance(show_out, str):
                        parsed = dict(
                            line.split("=", 1) for line in show_out.splitlines() if "=" in line
                        )
                        if parsed.get("LoadState") == "loaded" and "InvocationID" in parsed:
                            after = parsed
                except Exception:
                    after = None
    except Exception:
        mutation=_typed_from_helper(None, before=before, dispatched=True)
        _finalize_production_write_retrying(
            claim, applied=None, fence_token=token, dispatched=True, mutation=mutation
        )
        # Lost/uncertain external response must never report verified success.
        return False
    mutation=_typed_from_helper(
        helper_raw if helper_raw is not None else applied,
        before=before,
        after=after,
        dispatched=dispatched,
    )
    if applied is True and mutation.get("outcome") == "confirmed_applied":
        _mark_claim_verifying(claim, fence_token=token, mutation=mutation)
    independent_verified, verification, learning_event, jira_events = _evaluate_independent_verify(
        claim, verify=verify, fence_token=token, applied=applied
    )
    final=_finalize_production_write_retrying(
        claim,
        applied=applied,
        fence_token=token,
        dispatched=dispatched,
        mutation=mutation,
        independent_verified=independent_verified,
        verification=verification,
        learning_event=learning_event,
        jira_events=jira_events,
    )
    # Applied-alone is never API success; only verified_automatic_repair is.
    return _production_write_verified(final)

def production_docker_write(service,ident,dispatch,*,forward=False,config=None,observe=None):
    if not re.fullmatch(r"[a-f0-9]{64}",ident) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        return False
    target="docker:"+service
    cfg=config if isinstance(config,dict) else {}
    enrolled=_require_enrollment_if_configured(
        cfg, target=target, operation="start", device_id=service, resource_id=ident
    )
    if enrolled.get("allowed") is not True:
        return False
    if executor_stop_active():
        return False
    # Genuine trusted observation at this boundary — never fabricate exited state.
    observer = observe or (lambda container_id: observe_docker_container(container_id, name=service))
    try:
        before_obs = observer(ident)
    except Exception:
        return False
    if not isinstance(before_obs, dict) or before_obs.get("Id") != ident:
        return False
    state = before_obs.get("State")
    if state == "running":
        # Start is not applicable to an already-running container.
        return False
    if state not in ("exited", "created", "dead"):
        return False
    before_state = {
        "Id": ident,
        "State": state,
        "StartedAt": before_obs.get("StartedAt"),
        "RestartPolicy": before_obs.get("RestartPolicy"),
        "Health": before_obs.get("Health"),
        "Name": before_obs.get("Name") or service,
    }
    token=production_dispatch_token(target,dispatch,forward_only=forward)
    if executor_stop_active():
        return False
    authorize_transport_write=_load_authorize_transport_write()
    management,dependency=_authority_evidence(cfg, device=service)
    decision=authorize_transport_write(
        path_id="docker.container_start",
        operation_class="automatic",
        dispatch=dispatch,
        target=target,
        before_state=before_state,
        operation="start",
        platform_fence_token=token,
        management_evidence=management,
        dependency_evidence=dependency,
        enrolled_operations=("start",),
    )
    if decision.get("allowed") is not True:
        return False
    if executor_stop_active():
        return False
    # Revalidate observation immediately before mutation.
    try:
        recheck = observer(ident)
    except Exception:
        return False
    if recheck.get("Id") != ident or recheck.get("State") != state:
        return False
    claim=_claim_before_production_write(
        dispatch=dispatch,
        target=target,
        fence_token=token,
        operation="start",
        before_state=before_state,
    )
    if claim.get("status")!="claimed":
        return False
    applied=None
    dispatched=False
    helper_raw=None
    after=None
    try:
        if executor_stop_active():
            applied=False
            helper_raw="blocked"
        else:
            dispatched=True
            expected=ident+":"+state
            result=subprocess.run(
                [
                    "/usr/bin/sudo","-n","/usr/local/sbin/infraops-device-write",
                    "docker",ident,"start",str(token),dispatch,expected,
                ],
                capture_output=True,text=True,timeout=40,
            )
            helper_raw=result.stdout.strip()
            applied=(result.returncode==0 and helper_raw=="applied")
            try:
                after=observer(ident)
                if after.get("Id") != ident:
                    helper_raw = {"outcome": "uncertain", "detail": "container_replaced", "observed": after}
                    applied = None
            except Exception:
                after = None
    except Exception:
        mutation=_typed_from_helper(None, before=before_state, dispatched=True)
        _finalize_production_write_retrying(
            claim, applied=None, fence_token=token, dispatched=True, mutation=mutation
        )
        return False
    mutation=_typed_from_helper(
        helper_raw if helper_raw is not None else applied,
        before=before_state,
        after=after,
        dispatched=dispatched,
    )
    if applied is True and mutation.get("outcome") == "confirmed_applied":
        _mark_claim_verifying(claim, fence_token=token, mutation=mutation)
    independent_verified = False
    verification = None
    learning_event = None
    jira_events = None
    if applied is True:
        # Fresh observation — never reuse the post-mutate transport copy as evidence.
        def _docker_independent_observe():
            try:
                observed = observer(ident)
            except Exception as exc:
                return {"ok": False, "reason": f"observe_error:{type(exc).__name__}"}
            if not isinstance(observed, dict) or observed.get("Id") != ident:
                return {"ok": False, "reason": "identity_mismatch", "observed_state": observed if isinstance(observed, dict) else {}}
            if observed.get("State") != "running":
                return {"ok": False, "reason": "not_running", "observed_state": observed}
            return {"ok": True, "observed_state": observed}

        independent_verified, verification, learning_event, jira_events = _evaluate_independent_verify(
            claim,
            verify=_docker_independent_observe,
            fence_token=token,
            applied=True,
        )
    final=_finalize_production_write_retrying(
        claim,
        applied=applied,
        fence_token=token,
        dispatched=dispatched,
        mutation=mutation,
        independent_verified=independent_verified,
        verification=verification,
        learning_event=learning_event,
        jira_events=jira_events,
    )
    return _production_write_verified(final)


def production_maintenance_write(config,device,kind,resource,dispatch,ssh,*,verify=None):
    import hashlib
    if config.get("device_fencing")!="host-helper-v1" or kind not in ("plex","certificate","fibaro","wan"):
        return False
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,63}",resource) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        return False
    # PR31: admission→execution binding when present.
    required_token=config.get("admission_token")
    if required_token is not None:
        expected=config.get("expected_admission_token")
        if not isinstance(required_token,str) or not required_token or required_token!=expected:
            return False
    target="maintenance:"+hashlib.sha256((kind+":"+device+":"+resource).encode()).hexdigest()
    enrolled=_require_enrollment_if_configured(
        config, target=target, operation="apply", device_id=device, resource_id=resource
    )
    if enrolled.get("allowed") is not True:
        return False
    token=production_dispatch_token(target,dispatch)
    command="sudo -n /usr/local/sbin/infraops-device-write "+kind+" "+resource+" apply "+str(token)+" "+dispatch+" ready"
    if executor_stop_active():
        return False
    authorize_transport_write=_load_authorize_transport_write()
    path_map={"plex":"plex.enrolled_maintenance","fibaro":"smarthome.fibaro_maintenance"}
    path_id=path_map.get(kind,"qnap.enrolled_maintenance")
    before_state={"resource":resource,"ready":True}
    management,dependency=_authority_evidence({**config,"allow_auto_maintenance":True}, device=device)
    decision=authorize_transport_write(
        path_id=path_id,
        operation_class="automatic",
        dispatch=dispatch,
        target=target,
        before_state=before_state,
        operation="apply",
        platform_fence_token=token,
        management_evidence=management,
        dependency_evidence=dependency,
        enrolled_operations=("apply",),
    )
    if decision.get("allowed") is not True:
        return False
    if executor_stop_active():
        return False
    claim=_claim_before_production_write(
        dispatch=dispatch,
        target=target,
        fence_token=token,
        operation="apply",
        before_state=before_state,
    )
    if claim.get("status")!="claimed":
        return False
    applied=None
    dispatched=False
    try:
        if executor_stop_active():
            applied=False
        else:
            dispatched=True
            code,raw=ssh(config,command)
            applied=(code==0 and raw=="applied")
    except Exception:
        applied=None
        _finalize_production_write_retrying(
            claim, applied=None, fence_token=token, dispatched=True
        )
        return False
    mutation=_typed_from_helper(applied, before=before_state, dispatched=dispatched)
    if applied is True and mutation.get("outcome") == "confirmed_applied":
        _mark_claim_verifying(claim, fence_token=token, mutation=mutation)
    # PR31: wire independent verifier like service/docker writes.
    verify_cb=verify if callable(verify) else config.get("verify")
    independent_verified, verification, learning_event, jira_events = _evaluate_independent_verify(
        claim, verify=verify_cb if callable(verify_cb) else None, fence_token=token, applied=applied
    )
    final=_finalize_production_write_retrying(
        claim,
        applied=applied,
        fence_token=token,
        dispatched=dispatched,
        mutation=mutation,
        independent_verified=independent_verified,
        verification=verification,
        learning_event=learning_event,
        jira_events=jira_events,
    )
    return _production_write_verified(final)


# Fixed capability contracts for physical recovery paths. These are not
# rollback registrations: a fenced recovery command is not atomic restore.
PHYSICAL_RECOVERY_CONTRACTS = {
    "mikrotik": {"operation":"access_enable","rpc":"full_auto_access_enable","fencing":"routeros-exclusive-v1","rollback":False,"verification":"independent_link_health"},
    "technitium": {"operation":"service_start","rpc":"full_auto_service_start","fencing":"host-helper-v1","rollback":False,"verification":"independent_dns_query"},
    "ubuntu": {"operation":"service_start","rpc":"full_auto_service_start","fencing":"host-helper-v1","rollback":False,"verification":"independent_application_health"},
    "docker": {"operation":"container_start","rpc":"full_auto_docker_start","fencing":"host-helper-v1","rollback":False,"verification":"independent_application_health"},
    "qnap": {"operation":"plex_start","rpc":"full_auto_enrolled_maintenance","fencing":"host-helper-v1","rollback":False,"verification":"storage_and_independent_plex_health"},
}


def physical_recovery_capabilities():
    """Report compiled support, not device enrollment or authorization."""
    return {
        kind: {
            **contract,
            "authority": "none",
            "automatic_replay": False,
            "safe_multi_step_eligible": False,
            "requires_live_acceptance": True,
        }
        for kind, contract in PHYSICAL_RECOVERY_CONTRACTS.items()
    }


def extended_device_capability_snapshot():
    """Phase XXXVI observational catalog overlay — never invents healthy unknowns."""
    from .architecture.device_catalog import catalog_snapshot

    return {
        "contracts": physical_recovery_capabilities(),
        "catalog": catalog_snapshot(),
        "authority": "none",
        "automatic_write": False,
    }
