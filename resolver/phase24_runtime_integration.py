"""Phase XXIV — integrate Phase XXIII helpers into production runtime machinery.

Uses existing enrollment, authoritative fencing, execution claims, software
rollback contracts, Mode 1 registration, DNS transports, Jira sync hooks, and
incident memory — without a parallel mutation ledger and without filling
PRODUCTION_* registries. Isolated resources only.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Callable
from urllib import request

from . import enrollment_lifecycle as enroll
from . import execution_admission as admission
from . import mode1_runtime_registration as mode1
from . import phase23_acceptance as p23
from . import phase23_dns_transport as dns_tx
from .executor_guard import unified_executor_stop_active
from .multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from .rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS
from .software_rollback_contracts import (
    SystemdStartTransport,
    TypedMutationResult,
    execute_software_contract,
    validate_authoritative_fence,
)


def production_registries_empty() -> bool:
    return PRODUCTION_ROLLBACK_ADAPTERS == {} and PRODUCTION_MULTI_STEP_PLANS == {}


def assert_production_registries_empty() -> None:
    if not production_registries_empty():
        raise RuntimeError("production_registries_must_remain_empty")


def hash_upgrade_chain_artifacts(*, agent_src: str | bytes, executor_src: str | bytes) -> dict:
    """SHA-256 of actual generated upgrade-chain app.py / executor.py bodies."""
    agent = p23.hash_generated_artifact(agent_src)
    executor = p23.hash_generated_artifact(executor_src)
    if agent == executor:
        raise ValueError("agent_executor_hash_collision")
    return {
        "agent_sha256": agent,
        "executor_sha256": executor,
        "bound_artifact_sha256": executor,
        "release_binding": "upgrade_chain_generated",
    }


def enroll_generated_runtime_operation(
    *,
    enrollment_database: str | Path,
    acceptance_path: str | Path,
    agent_src: str | bytes,
    executor_src: str | bytes,
    expected_release_commit_sha: str,
    expected_device_id: str,
    expected_resource_id: str,
    expected_operation: str,
    expected_contract_version: str,
    acceptance_template: dict,
) -> dict:
    """Enroll using upgrade-chain artifact hashes (not synthetic short scripts)."""
    assert_production_registries_empty()
    hashes = hash_upgrade_chain_artifacts(agent_src=agent_src, executor_src=executor_src)
    return {
        **p23.bind_enrollment_to_generated_artifacts(
            enrollment_database=enrollment_database,
            acceptance_template=acceptance_template,
            agent_src=agent_src,
            executor_src=executor_src,
            expected_release_commit_sha=expected_release_commit_sha,
            expected_device_id=expected_device_id,
            expected_resource_id=expected_resource_id,
            expected_operation=expected_operation,
            expected_contract_version=expected_contract_version,
            acceptance_path=acceptance_path,
        ),
        **hashes,
        "production_registries_empty": True,
    }


def authoritative_mode1_preflight(
    *,
    enrollment_database: str | Path,
    target: str,
    version: str,
    device_id: str,
    resource_id: str,
    release_commit_sha: str | None,
    fence_database: str | Path,
    fence_token: int,
    dispatch: str,
    incident: str,
    generation: int,
    operation: str,
    contract_version: str,
    expected_owner: str | None = None,
    stop_probe: Callable[[], bool] | None = None,
) -> dict:
    """Gate Mode 1 using unified Emergency Stop + validate_authoritative_fence."""
    assert_production_registries_empty()
    stop_fn = stop_probe or unified_executor_stop_active
    if stop_fn() is True:
        return {
            "allowed": False,
            "reason": "emergency_stop_active",
            "production_registries_empty": True,
        }
    fence, fence_reason = validate_authoritative_fence(
        database=fence_database,
        fence_token=fence_token,
        dispatch=dispatch,
        target=resource_id,
        incident=incident,
        generation=generation,
        operation=operation,
        contract_version=contract_version,
    )
    if fence is None:
        return {
            "allowed": False,
            "reason": f"fence:{fence_reason}",
            "production_registries_empty": True,
        }
    if expected_owner is not None and fence.get("owner") != expected_owner:
        return {
            "allowed": False,
            "reason": "fence_owner_mismatch",
            "fence": fence,
            "production_registries_empty": True,
        }
    gate = mode1.mode1_automatic_rollback_authorized(
        enrollment_database=enrollment_database,
        target=target,
        version=version,
        device_id=device_id,
        resource_id=resource_id,
        release_commit_sha=release_commit_sha,
    )
    return {
        **gate,
        "fence": fence,
        "dispatch": dispatch,
        "incident": incident,
        "generation": generation,
        "production_registries_empty": True,
    }


class HttpAppStartTransport:
    """Software-contract transport for isolated HTTP external app recovery."""

    def __init__(self, app: p23.IsolatedExternalApp, *, resource_id: str = "http:external-app"):
        self.app = app
        self._resource_id = resource_id
        self.mutations = 0
        self._started_by: str | None = None

    def resource_id(self) -> str:
        return self._resource_id

    def contract_payload(self) -> dict:
        return {
            "target": "http-external-app-start",
            "version": "v1",
            "resource": self._resource_id,
            "operation": "start",
        }

    def read_state(self) -> dict:
        return self.before_state()

    def before_state(self) -> dict:
        healthy = self.app.health_ok()
        return {
            "ActiveState": "active" if healthy else "failed",
            "healthy": healthy,
            "mutations": self.app.mutation_count,
            "Id": self._resource_id,
            "InvocationID": f"mut-{self.app.mutation_count}",
            "started_by": self._started_by,
        }

    def apply(self, dispatch: str) -> TypedMutationResult:
        before = self.app.mutation_count
        self.app.recover()
        self.mutations = self.app.mutation_count
        if self.app.mutation_count != before + 1:
            return TypedMutationResult("ambiguous")
        self._started_by = dispatch
        return TypedMutationResult("confirmed_applied", observed=self.before_state())

    def start(self, dispatch: str) -> TypedMutationResult:
        return self.apply(dispatch)

    def verify_applied(self, after: dict, dispatch: str, before: dict) -> bool:
        return (
            isinstance(after, dict)
            and after.get("ActiveState") == "active"
            and after.get("healthy") is True
            and after.get("mutations", 0) == before.get("mutations", 0) + 1
        )

    def same_recovery_ownership(self, after: dict, before: dict, dispatch: str) -> bool:
        return after.get("started_by") == dispatch

    def rollback(self, dispatch: str) -> TypedMutationResult:
        # Inverse without a second /recover mutation: mark unhealthy again.
        self.app._healthy = False
        if self._started_by == dispatch:
            self._started_by = None
        return TypedMutationResult("confirmed_applied", observed=self.before_state())

    def stop_if_ours(self, dispatch: str) -> TypedMutationResult:
        return self.rollback(dispatch)

    def verify_restored(self, restored: dict, expected_before: dict) -> bool:
        return (
            isinstance(restored, dict)
            and restored.get("ActiveState") == expected_before.get("ActiveState")
            and restored.get("Id") == expected_before.get("Id")
        )


def seed_claim_prerequisites(
    *,
    database: str | Path,
    dispatch: str,
    incident: str,
    generation: int,
    target: str,
    fence_token: int,
    owner: str = "phase24-exec",
) -> None:
    """Seed reservation/fence/case rows required by claim_execution (hermetic)."""
    path = Path(database)
    with sqlite3.connect(path) as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS recovery_reservations(
                target TEXT, incident TEXT, generation INTEGER, dispatch TEXT PRIMARY KEY, state TEXT);
            CREATE TABLE IF NOT EXISTS recovery_reservation_history(
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT, incident TEXT, generation INTEGER, dispatch TEXT, state TEXT, observed REAL);
            CREATE TABLE IF NOT EXISTS platform_fences(
                token INTEGER PRIMARY KEY, dispatch TEXT, target TEXT, owner TEXT, scope TEXT,
                state TEXT, incident TEXT, generation INTEGER, operation TEXT, contract_version TEXT);
            CREATE TABLE IF NOT EXISTS resolver_cases(
                id TEXT NOT NULL, generation INTEGER NOT NULL, phase TEXT,
                grafana TEXT, attempts INTEGER, operation TEXT, detail TEXT,
                fingerprint TEXT, PRIMARY KEY(id, generation));
            """
        )
        db.execute(
            "INSERT OR REPLACE INTO recovery_reservations VALUES (?,?,?,?,?)",
            (target, incident, generation, dispatch, "claimed"),
        )
        db.execute(
            """INSERT INTO recovery_reservation_history
               (target,incident,generation,dispatch,state,observed)
               VALUES (?,?,?,?,?,?)""",
            (target, incident, generation, dispatch, "claimed", time.time()),
        )
        db.execute(
            "INSERT OR REPLACE INTO platform_fences VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                fence_token,
                dispatch,
                target,
                owner,
                "single_target",
                "active",
                incident,
                generation,
                "http_recover",
                "v1",
            ),
        )
        db.execute(
            """INSERT OR REPLACE INTO resolver_cases
               (id,generation,phase,grafana,attempts,operation,detail,fingerprint)
               VALUES (?,?,?,?,?,?,?,?)""",
            (incident, generation, "dispatching", "firing", 1, None, None, "fp-phase24"),
        )
        db.commit()


def claim_or_reject_duplicate(
    *,
    database: str | Path,
    dispatch: str,
    incident: str,
    generation: int,
    target: str,
    fence_token: int,
    operation: str,
    before_state: dict,
    executor_id: str,
    seed_if_needed: bool = True,
) -> dict:
    """Use authoritative execution claims — never a parallel mutation journal."""
    assert_production_registries_empty()
    if seed_if_needed:
        path = Path(database)
        with sqlite3.connect(path) as db:
            row = db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_reservations'"
            ).fetchone()
            has = False
            if row:
                has = (
                    db.execute(
                        "SELECT 1 FROM recovery_reservations WHERE dispatch=?",
                        (dispatch,),
                    ).fetchone()
                    is not None
                )
        if not has:
            seed_claim_prerequisites(
                database=database,
                dispatch=dispatch,
                incident=incident,
                generation=generation,
                target=target,
                fence_token=fence_token,
            )
    return admission.claim_execution(
        database,
        dispatch=dispatch,
        incident=incident,
        generation=generation,
        target=target,
        fence_token=fence_token,
        operation=operation,
        before_state=before_state,
        executor_id=executor_id,
    )


def execute_mode1_automatic_rollback(
    *,
    enrollment_database: str | Path,
    transport: SystemdStartTransport | HttpAppStartTransport,
    dispatch: str,
    fence_token: int,
    fence_database: str | Path,
    ledger_database: str | Path,
    incident: str,
    generation: int,
    device_id: str,
    release_commit_sha: str,
    independent_verifier: Callable,
    stop_clear: Callable[[], bool] | None = None,
    journal: Callable | None = None,
) -> dict:
    """Execute enrolled recovery with rollback_on_failure through Mode 1 contracts."""
    assert_production_registries_empty()
    stop = stop_clear or (lambda: unified_executor_stop_active() is not True)
    result = mode1.execute_mode1_enrolled_recovery(
        transport=transport,
        dispatch=dispatch,
        stop_clear=stop,
        journal=journal or (lambda **_k: None),
        fence_token=fence_token,
        ledger_database=ledger_database,
        fence_database=fence_database,
        incident=incident,
        generation=generation,
        independent_verifier=independent_verifier,
        mode="recovery",
        rollback_on_failure=True,
        enrollment_database=str(enrollment_database),
        device_id=device_id,
        release_commit_sha=release_commit_sha,
    )
    assert_production_registries_empty()
    return {**result, "production_registries_empty": True}


def multi_step_dns_fail_recover_then_app(
    *,
    dns_name: str,
    dns_answer: str,
    wrong_answer: str,
    dispatch: str,
    claim_database: str | Path,
    incident: str,
    generation: int,
    fence_token: int,
    executor_id: str,
    emergency_stop_active: bool | None = None,
) -> dict:
    """Detect failed DNS, restore responder, verify UDP+TCP, then recover HTTP app once via claims."""
    assert_production_registries_empty()
    if emergency_stop_active is None:
        emergency_stop_active = unified_executor_stop_active() is True
    if emergency_stop_active is True:
        return {
            "status": "blocked",
            "reason": "emergency_stop_active",
            "step": "preflight",
            "production_registries_empty": True,
        }

    with dns_tx.IsolatedDnsResponder(name=dns_name, answer=wrong_answer) as dns:
        # Step 1: detect unhealthy peer (wrong A record on both transports).
        failed = dns_tx.verify_dns_peer_udp_and_tcp(
            address=dns.host,
            name=dns_name,
            expected_a=dns_answer,
            port=int(dns.port),
        )
        if failed.get("peer_healthy") is True:
            return {
                "status": "failed",
                "reason": "expected_dns_failure_not_observed",
                "step": "dns_detect",
                "dns": failed,
                "production_registries_empty": True,
            }

        # Step 2: recover DNS (restore authoritative answer) — isolated only.
        dns.answer = dns_answer
        restored = dns_tx.verify_dns_peer_udp_and_tcp(
            address=dns.host,
            name=dns_name,
            expected_a=dns_answer,
            port=int(dns.port),
        )
        if restored.get("peer_healthy") is not True:
            return {
                "status": "failed",
                "reason": "dns_not_restored",
                "step": "dns_recover_verify",
                "dns_before": failed,
                "dns_after": restored,
                "dns_query_counts": dict(dns.query_counts),
                "production_registries_empty": True,
            }

        with p23.IsolatedExternalApp() as app:
            before_state = {"ActiveState": "failed", "healthy": False}
            claim = claim_or_reject_duplicate(
                database=claim_database,
                dispatch=dispatch,
                incident=incident,
                generation=generation,
                target="http:external-app",
                fence_token=fence_token,
                operation="http_recover",
                before_state=before_state,
                executor_id=executor_id,
            )
            if claim.get("status") != "claimed":
                return {
                    "status": "blocked",
                    "reason": f"claim:{claim.get('reason')}",
                    "step": "claim",
                    "claim": claim,
                    "dns_after": restored,
                    "production_registries_empty": True,
                }

            transport = HttpAppStartTransport(app)
            applied = transport.start(dispatch)
            if applied.outcome != "confirmed_applied":
                return {
                    "status": "failed",
                    "reason": "app_mutation_failed",
                    "step": "app_recover",
                    "claim": claim,
                    "production_registries_empty": True,
                }

            # Duplicate claim for same dispatch must fail closed (crash replay).
            replay = claim_or_reject_duplicate(
                database=claim_database,
                dispatch=dispatch,
                incident=incident,
                generation=generation,
                target="http:external-app",
                fence_token=fence_token,
                operation="http_recover",
                before_state=before_state,
                executor_id=executor_id,
            )
            healthy = app.health_ok()
            return {
                "status": "ok" if healthy else "failed",
                "reason": "verified" if healthy else "app_health_failed",
                "step": "app_recheck",
                "dns_before": failed,
                "dns_after": restored,
                "dns_query_counts": dict(dns.query_counts),
                "mutations": app.mutation_count,
                "claim": claim,
                "replay_claim": replay,
                "duplicate_blocked": replay.get("reason") == "duplicate_dispatch",
                "production_registries_empty": True,
            }


def memory_assisted_plan_selection(
    *,
    database: str | Path,
    fingerprint: str,
    preferred_runbook: str,
    current_resource_healthy: bool,
    operation_enrolled: bool,
) -> dict:
    """Memory may prefer a runbook, but recurring unhealthy+enrolled ops still run."""
    assert_production_registries_empty()
    decision = p23.incident_memory_reuse_decision(
        database=database,
        fingerprint=fingerprint,
        preferred_runbook=preferred_runbook,
    )
    if decision.get("reuse") is not True:
        return {
            **decision,
            "authorize_mutation": operation_enrolled is True and current_resource_healthy is not True,
            "revalidated": True,
            "production_registries_empty": True,
        }
    # Historical match must not permanently suppress a genuine recurrence.
    if current_resource_healthy is not True and operation_enrolled is True:
        return {
            **decision,
            "reuse": True,
            "authorize_mutation": True,
            "reason": "recurring_unhealthy_revalidated",
            "revalidated": True,
            "suppress_recovery": False,
            "production_registries_empty": True,
        }
    return {
        **decision,
        "authorize_mutation": False,
        "reason": "healthy_reuse_no_mutation",
        "revalidated": True,
        "suppress_recovery": True,
        "production_registries_empty": True,
    }


def execute_supported_software_adapter(
    *,
    adapter_id: str,
    transport,
    dispatch: str,
    fence_token: int,
    fence_database: str | Path,
    ledger_database: str | Path,
    incident: str,
    generation: int,
    enrollment_database: str | Path | None = None,
    device_id: str | None = None,
    release_commit_sha: str | None = None,
    independent_verifier: Callable | None = None,
    stop_clear: Callable[[], bool] | None = None,
) -> dict:
    """Run an enrolled software adapter through execute_software_contract (registries empty)."""
    assert_production_registries_empty()
    supported = {
        "systemd",
        "docker",
        "http_external",
        "technitium",  # service_start path via systemd-like transport in hermetic tests
    }
    if adapter_id not in supported:
        return {
            "status": "blocked",
            "reason": "adapter_physical_or_unenrolled",
            "adapter_id": adapter_id,
            "physical_writes": "NO-GO",
            "production_registries_empty": True,
        }
    stop = stop_clear or (lambda: unified_executor_stop_active() is not True)
    kwargs = dict(
        transport=transport,
        dispatch=dispatch,
        stop_clear=stop,
        journal=lambda **_k: None,
        fence_token=fence_token,
        ledger_database=ledger_database,
        fence_database=fence_database,
        incident=incident,
        generation=generation,
        independent_verifier=independent_verifier
        or (lambda phase: {"source": "local_reader", "observed": time.time(), "observed_state": transport.read_state()}),
        mode="recovery",
        rollback_on_failure=False,
    )
    if enrollment_database is not None:
        kwargs["enrollment_database"] = str(enrollment_database)
        kwargs["device_id"] = device_id or ""
        kwargs["release_commit_sha"] = release_commit_sha
        result = mode1.execute_mode1_enrolled_recovery(**kwargs)
    else:
        result = execute_software_contract(**kwargs)
    assert_production_registries_empty()
    return {**result, "adapter_id": adapter_id, "production_registries_empty": True}


def jira_lifecycle_against_isolated_service(
    *,
    base_url: str,
    summary: str,
    labels: list[str],
    reopen: bool = True,
) -> dict:
    """Drive create → resolve → recur/reopen against an isolated Jira-compatible HTTP API."""
    assert_production_registries_empty()

    def _post(path: str, body: dict, method: str = "POST") -> tuple[int, dict | None]:
        req = request.Request(
            base_url.rstrip("/") + path,
            data=json.dumps(body).encode(),
            method=method,
            headers={"Content-Type": "application/json"},
        )
        try:
            with request.urlopen(req, timeout=3) as resp:
                raw = resp.read()
                payload = json.loads(raw.decode()) if raw else None
                return resp.status, payload if isinstance(payload, dict) else None
        except Exception as exc:
            return 0, {"error": str(exc)}

    def _get(path: str) -> dict:
        with request.urlopen(base_url.rstrip("/") + path, timeout=3) as resp:
            return json.loads(resp.read().decode())

    code, created = _post("/rest/api/3/issue", {"fields": {"summary": summary, "labels": labels}})
    if code not in (200, 201) or not created or "key" not in created:
        return {"status": "failed", "reason": "jira_create_failed", "code": code, "body": created}
    key = created["key"]
    _post(f"/rest/api/3/issue/{key}/transitions", {"transition": {"id": "21"}})
    issue = _get(f"/rest/api/3/issue/{key}")
    resolved = issue.get("fields", {}).get("resolution") is not None
    reopened = False
    if reopen:
        _post(f"/rest/api/3/issue/{key}/transitions", {"transition": {"id": "11"}})
        issue2 = _get(f"/rest/api/3/issue/{key}")
        reopened = issue2.get("fields", {}).get("resolution") is None
        # Resolve again after recurrence.
        _post(f"/rest/api/3/issue/{key}/transitions", {"transition": {"id": "21"}})
        issue = _get(f"/rest/api/3/issue/{key}")
        resolved = issue.get("fields", {}).get("resolution") is not None
    return {
        "status": "ok" if resolved else "failed",
        "key": key,
        "resolved": resolved,
        "reopened": reopened,
        "recurrence_handled": reopen is True and reopened is True and resolved is True,
        "production_jira": False,
        "production_registries_empty": True,
    }


def readiness_evidence_or_unknown(snapshot: dict) -> dict:
    """Missing authoritative evidence must not be presented as healthy."""
    if not isinstance(snapshot, dict):
        return {"ready": False, "evidence": "missing", "authority": "none"}
    required = (
        "unified_stop_active",
        "trusted_database",
        "unresolved_claims",
        "enrollment_active",
        "jira_backlog",
    )
    missing = [k for k in required if k not in snapshot]
    if missing:
        return {
            **snapshot,
            "ready": False,
            "evidence_complete": False,
            "missing_fields": missing,
            "auto_recovery_available": False,
            "authority": "none",
        }
    if snapshot.get("trusted_database") is not True:
        return {
            **snapshot,
            "ready": False,
            "evidence_complete": True,
            "auto_recovery_available": False,
            "authority": "none",
        }
    return {**snapshot, "evidence_complete": True}
