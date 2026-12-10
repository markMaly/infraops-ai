"""Phase XXIV/XXV production-facing recovery helpers (no synthetic authority).

Uses existing enrollment, authoritative fencing, execution claims, software
rollback contracts, Mode 1 registration, DNS transports, Jira sync hooks, and
incident memory — without a parallel mutation ledger and without filling
PRODUCTION_* registries.

Phase XXV: never seed missing reservations/fences/cases; never authorize from
Incident Memory; Emergency Stop and fence owner are mandatory; DNS recovery
mutates the isolated DNS service; HTTP rollback uses the inverse HTTP API;
multi-step paths finalize claims authoritatively.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Callable
from urllib import request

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


def emergency_stop_blocks_mutations(*, test_stop_probe: Callable[[], bool] | None = None) -> bool:
    """True when mutations must be blocked. Unknown/malformed stop ⇒ block."""
    if test_stop_probe is not None:
        try:
            return test_stop_probe() is True
        except Exception:
            return True
    try:
        active = unified_executor_stop_active()
    except Exception:
        return True
    if active is True:
        return True
    if active is False:
        return False
    return True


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
    expected_owner: str,
    test_stop_probe: Callable[[], bool] | None = None,
) -> dict:
    """Gate Mode 1: unified Emergency Stop + exact fence owner + enrollment."""
    assert_production_registries_empty()
    if not isinstance(expected_owner, str) or not expected_owner:
        return {
            "allowed": False,
            "reason": "fence_owner_required",
            "production_registries_empty": True,
        }
    if emergency_stop_blocks_mutations(test_stop_probe=test_stop_probe):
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
    if fence.get("owner") != expected_owner:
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
            "rollbacks": self.app.rollback_count,
            "Id": self._resource_id,
            "InvocationID": f"mut-{self.app.mutation_count}-rb-{self.app.rollback_count}",
            "started_by": self._started_by,
        }

    def apply(self, dispatch: str) -> TypedMutationResult:
        if emergency_stop_blocks_mutations():
            return TypedMutationResult("uncertain", detail="emergency_stop_active")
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
        """Inverse via HTTP POST /rollback — not direct health-field mutation."""
        if emergency_stop_blocks_mutations():
            return TypedMutationResult("uncertain", detail="emergency_stop_active")
        if self._started_by != dispatch:
            return TypedMutationResult("confirmed_not_applied", detail="not_owner")
        before_rolls = self.app.rollback_count
        self.app.rollback()
        if self.app.rollback_count != before_rolls + 1:
            return TypedMutationResult("ambiguous")
        self._started_by = None
        return TypedMutationResult("confirmed_applied", observed=self.before_state())

    def stop_if_ours(self, dispatch: str) -> TypedMutationResult:
        return self.rollback(dispatch)

    def verify_restored(self, restored: dict, expected_before: dict) -> bool:
        return (
            isinstance(restored, dict)
            and restored.get("ActiveState") == expected_before.get("ActiveState")
            and restored.get("Id") == expected_before.get("Id")
            and restored.get("healthy") is not True
        )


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
) -> dict:
    """Authoritative claim only — never seeds missing reservation/fence/case rows."""
    assert_production_registries_empty()
    if emergency_stop_blocks_mutations():
        return {"status": "blocked", "reason": "emergency_stop", "writes": 0}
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


def finalize_verified_claim(
    *,
    database: str | Path,
    dispatch: str,
    executor_id: str,
    fence_token: int,
    verified: bool,
    incident: str | None = None,
    generation: int | None = None,
    target: str | None = None,
    operation: str | None = None,
    observed_state: dict | None = None,
) -> dict:
    """Mark verifying then terminal finalize — never leave successful recoveries claimed."""
    assert_production_registries_empty()
    verifying = admission.mark_execution_verifying(
        database,
        dispatch=dispatch,
        executor_id=executor_id,
        fence_token=fence_token,
        detail={"phase": "independent_verify", "mutation": {"outcome": "confirmed_applied"}},
    )
    if verifying.get("status") not in ("ok", "verifying", "updated"):
        return {
            "status": "rejected",
            "reason": f"verifying:{verifying.get('reason')}",
            "verifying": verifying,
        }
    if verified:
        evidence = {
            "dispatch": dispatch,
            "incident": incident or verifying.get("incident"),
            "generation": generation if generation is not None else verifying.get("generation"),
            "resource": target or verifying.get("target"),
            "operation": operation or "http_recover",
            "executor_id": executor_id,
            "fence_token": fence_token,
            "observed": time.time(),
            "observed_state": observed_state
            if isinstance(observed_state, dict)
            else {"ActiveState": "active", "healthy": True},
            "ok": True,
            "source": "independent_observe",
        }
        terminal = admission.finalize_execution(
            database,
            dispatch=dispatch,
            executor_id=executor_id,
            outcome="verified_automatic_repair",
            fence_token=fence_token,
            detail={
                "applied": True,
                "independent_verified": True,
                "verification": evidence,
            },
        )
    else:
        terminal = admission.finalize_execution(
            database,
            dispatch=dispatch,
            executor_id=executor_id,
            outcome="failed_verification",
            fence_token=fence_token,
            detail={"applied": True, "independent_verified": False},
        )
    return {"verifying": verifying, "terminal": terminal}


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
    expected_owner: str,
    journal: Callable | None = None,
    test_stop_probe: Callable[[], bool] | None = None,
) -> dict:
    """Execute enrolled recovery with rollback_on_failure through Mode 1 contracts."""
    assert_production_registries_empty()
    pre = authoritative_mode1_preflight(
        enrollment_database=enrollment_database,
        target=(transport.contract_payload() or {}).get("target") or "systemd-enrolled-start",
        version=(transport.contract_payload() or {}).get("version") or "v1",
        device_id=device_id,
        resource_id=transport.resource_id(),
        release_commit_sha=release_commit_sha,
        fence_database=fence_database,
        fence_token=fence_token,
        dispatch=dispatch,
        incident=incident,
        generation=generation,
        operation=(transport.contract_payload() or {}).get("operation") or "start",
        contract_version=(transport.contract_payload() or {}).get("version") or "v1",
        expected_owner=expected_owner,
        test_stop_probe=test_stop_probe,
    )
    if pre.get("allowed") is not True:
        return {
            "status": "blocked",
            "reason": pre.get("reason"),
            "preflight": pre,
            "production_registries_empty": True,
        }

    def stop_clear() -> bool:
        return emergency_stop_blocks_mutations(test_stop_probe=test_stop_probe) is not True

    result = mode1.execute_mode1_enrolled_recovery(
        transport=transport,
        dispatch=dispatch,
        stop_clear=stop_clear,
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
    return {**result, "preflight": pre, "production_registries_empty": True}


def multi_step_dns_fail_recover_then_app(
    *,
    dns_name: str,
    dns_answer: str,
    dispatch: str,
    claim_database: str | Path,
    incident: str,
    generation: int,
    fence_token: int,
    executor_id: str,
    test_stop_probe: Callable[[], bool] | None = None,
) -> dict:
    """Failed DNS1 service → actual restore → UDP/TCP verify → claim → HTTP app → finalize."""
    assert_production_registries_empty()
    if emergency_stop_blocks_mutations(test_stop_probe=test_stop_probe):
        return {
            "status": "blocked",
            "reason": "emergency_stop_active",
            "step": "preflight",
            "production_registries_empty": True,
        }

    # Healthy DNS2 peer (always-correct responder) for dependency admission evidence.
    with dns_tx.IsolatedDnsResponder(name=dns_name, answer=dns_answer) as dns2:
        peer2 = dns_tx.verify_dns_peer_udp_and_tcp(
            address=dns2.host,
            name=dns_name,
            expected_a=dns_answer,
            port=int(dns2.port),
        )
        if peer2.get("peer_healthy") is not True:
            return {
                "status": "failed",
                "reason": "dns2_peer_unhealthy",
                "step": "dependency_admission",
                "dns2": peer2,
                "production_registries_empty": True,
            }

        with dns_tx.IsolatedDnsResponder(name=dns_name, answer=dns_answer) as dns1:
            # Induce actual DNS1 outage via service stop (not answer-field flip).
            outage = dns1.fail_service()
            try:
                failed = dns_tx.verify_dns_peer_udp_and_tcp(
                    address="127.0.0.1",
                    name=dns_name,
                    expected_a=dns_answer,
                    port=int(outage["port"]),
                )
            except Exception:
                failed = {
                    "udp_ok": False,
                    "tcp_ok": False,
                    "peer_healthy": False,
                    "port": outage["port"],
                }
            if failed.get("peer_healthy") is True:
                return {
                    "status": "failed",
                    "reason": "expected_dns1_failure_not_observed",
                    "step": "dns_detect",
                    "dns1": failed,
                    "production_registries_empty": True,
                }

            # Actual enrolled-style DNS service mutation: restart listeners.
            restored_svc = dns1.restore_service()
            restored = dns_tx.verify_dns_peer_udp_and_tcp(
                address=dns1.host,
                name=dns_name,
                expected_a=dns_answer,
                port=int(dns1.port),
            )
            if restored.get("peer_healthy") is not True:
                return {
                    "status": "failed",
                    "reason": "dns1_not_restored",
                    "step": "dns_recover_verify",
                    "dns_before": failed,
                    "dns_after": restored,
                    "dns_service": restored_svc,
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
                applied = transport.apply(dispatch)
                if applied.outcome != "confirmed_applied":
                    finalize_verified_claim(
                        database=claim_database,
                        dispatch=dispatch,
                        executor_id=executor_id,
                        fence_token=fence_token,
                        verified=False,
                        incident=incident,
                        generation=generation,
                        target="http:external-app",
                        operation="http_recover",
                        observed_state=transport.read_state(),
                    )
                    return {
                        "status": "failed",
                        "reason": "app_mutation_failed",
                        "step": "app_recover",
                        "claim": claim,
                        "production_registries_empty": True,
                    }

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
                observed = transport.read_state()
                final = finalize_verified_claim(
                    database=claim_database,
                    dispatch=dispatch,
                    executor_id=executor_id,
                    fence_token=fence_token,
                    verified=healthy is True and observed.get("healthy") is True,
                    incident=incident,
                    generation=generation,
                    target="http:external-app",
                    operation="http_recover",
                    observed_state=observed,
                )
                terminal_ok = (
                    isinstance(final.get("terminal"), dict)
                    and final["terminal"].get("status") in ("ok", "finalized", "committed")
                )
                # Never report success with unresolved claims.
                claim_state = None
                try:
                    import sqlite3

                    with sqlite3.connect(claim_database) as db:
                        row = db.execute(
                            "SELECT state FROM recovery_execution_claims WHERE dispatch=?",
                            (dispatch,),
                        ).fetchone()
                        claim_state = row[0] if row else None
                except Exception:
                    claim_state = "unknown"

                success = (
                    healthy is True
                    and claim_state not in ("claimed", "executing", "verifying")
                    and terminal_ok
                )
                return {
                    "status": "ok" if success else "failed",
                    "reason": "verified_terminal" if success else "unresolved_or_unhealthy",
                    "step": "terminal",
                    "dns_before": failed,
                    "dns_after": restored,
                    "dns2": peer2,
                    "dns_service_outage": outage,
                    "dns_service_restore": restored_svc,
                    "dns_query_counts": dict(dns1.query_counts),
                    "mutations": app.mutation_count,
                    "claim": claim,
                    "replay_claim": replay,
                    "duplicate_blocked": replay.get("reason") == "duplicate_dispatch",
                    "finalize": final,
                    "claim_state": claim_state,
                    "production_registries_empty": True,
                }


def memory_assisted_plan_selection(
    *,
    database: str | Path,
    fingerprint: str,
    preferred_runbook: str,
) -> dict:
    """Recommend a historical runbook only — never authorize production mutation."""
    assert_production_registries_empty()
    decision = p23.incident_memory_reuse_decision(
        database=database,
        fingerprint=fingerprint,
        preferred_runbook=preferred_runbook,
    )
    return {
        **decision,
        "recommended_runbook": preferred_runbook if decision.get("reuse") else None,
        "authorize_mutation": False,
        "requires_authoritative_recovery_engine": True,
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
    expected_owner: str,
    enrollment_database: str | Path | None = None,
    device_id: str | None = None,
    release_commit_sha: str | None = None,
    independent_verifier: Callable | None = None,
    test_stop_probe: Callable[[], bool] | None = None,
) -> dict:
    """Run an enrolled software adapter through execute_software_contract (registries empty)."""
    assert_production_registries_empty()
    supported = {"systemd", "docker", "http_external", "technitium"}
    if adapter_id not in supported:
        return {
            "status": "blocked",
            "reason": "adapter_physical_or_unenrolled",
            "adapter_id": adapter_id,
            "physical_writes": "NO-GO",
            "production_registries_empty": True,
        }
    if emergency_stop_blocks_mutations(test_stop_probe=test_stop_probe):
        return {
            "status": "blocked",
            "reason": "emergency_stop_active",
            "adapter_id": adapter_id,
            "production_registries_empty": True,
        }
    if enrollment_database is not None:
        pre = authoritative_mode1_preflight(
            enrollment_database=enrollment_database,
            target=(transport.contract_payload() or {}).get("target") or "systemd-enrolled-start",
            version=(transport.contract_payload() or {}).get("version") or "v1",
            device_id=device_id or "",
            resource_id=transport.resource_id(),
            release_commit_sha=release_commit_sha,
            fence_database=fence_database,
            fence_token=fence_token,
            dispatch=dispatch,
            incident=incident,
            generation=generation,
            operation=(transport.contract_payload() or {}).get("operation") or "start",
            contract_version=(transport.contract_payload() or {}).get("version") or "v1",
            expected_owner=expected_owner,
            test_stop_probe=test_stop_probe,
        )
        if pre.get("allowed") is not True:
            return {
                "status": "blocked",
                "reason": pre.get("reason"),
                "adapter_id": adapter_id,
                "preflight": pre,
                "production_registries_empty": True,
            }

    def stop_clear() -> bool:
        return emergency_stop_blocks_mutations(test_stop_probe=test_stop_probe) is not True

    kwargs = dict(
        transport=transport,
        dispatch=dispatch,
        stop_clear=stop_clear,
        journal=lambda **_k: None,
        fence_token=fence_token,
        ledger_database=ledger_database,
        fence_database=fence_database,
        incident=incident,
        generation=generation,
        independent_verifier=independent_verifier
        or (
            lambda phase: {
                "source": "local_reader",
                "observed": time.time(),
                "observed_state": transport.read_state(),
            }
        ),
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
    _post(f"/rest/api/3/issue/{key}/comment", {"body": "recovery evidence phase25"})
    _post(f"/rest/api/3/issue/{key}/transitions", {"transition": {"id": "21"}})
    issue = _get(f"/rest/api/3/issue/{key}")
    resolved = issue.get("fields", {}).get("resolution") is not None
    reopened = False
    if reopen:
        _post(f"/rest/api/3/issue/{key}/transitions", {"transition": {"id": "11"}})
        issue2 = _get(f"/rest/api/3/issue/{key}")
        reopened = issue2.get("fields", {}).get("resolution") is None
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


# Explicit tombstone: synthetic authority seeding is not a production API.
def seed_claim_prerequisites(*_args, **_kwargs):  # pragma: no cover - hard deny
    raise RuntimeError(
        "production_authority_seeding_forbidden; use tests.phase25_test_fixtures"
    )
