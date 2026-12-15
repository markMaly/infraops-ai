"""JI-15 — Cascading failure protection precheck.

Coordinates blast-radius, Emergency Stop, DNS peer fencing signals, and
distributed-incident conflict hints before any recovery *recommendation*.
Never authorizes execution; never marks resolved on HTTP 200 alone.
"""
from __future__ import annotations

import time
from typing import Any


def _call(module: str, name: str, *args, **kwargs):
    fn = globals().get(name)
    if not callable(fn):
        try:
            import importlib

            fn = getattr(importlib.import_module(module), name)
        except Exception:
            return None
    try:
        return fn(*args, **kwargs)
    except Exception:
        return None


def cascade_protection_precheck(
    *,
    target: str | None = None,
    dependencies: dict[str, list[str]] | None = None,
    critical: list[str] | None = None,
    management: list[str] | None = None,
    monitoring: list[str] | None = None,
    recovery: list[str] | None = None,
    operation_scope: str = "service",
    emergency_stop: bool = False,
    unified_stop_active: bool = False,
    dns_peer_uncertain: bool = False,
    conflicting_plans: list[dict[str, Any]] | None = None,
    grafana_available: bool | None = None,
    management_verified: bool | None = None,
    http_status_ok: bool | None = None,
    evidence_packs: dict[str, Any] | None = None,
    plan_id: str | None = None,
    expected_probes: list[str] | None = None,
    observed_probes: dict[str, Any] | None = None,
    diagnostic_enrollment: list | None = None,
    diagnostic_incident: dict[str, Any] | None = None,
    diagnostic_evidence: dict[str, Any] | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Fail-closed precheck for cascade-sensitive recovery planning."""
    now = time.time() if now is None else float(now)
    blocks: list[dict[str, Any]] = []
    claims: list[dict[str, Any]] = []
    impact = None

    # P2-B: domain advisory policy (Mode/Stop/freeze) — never bypasses execution_admission.
    # operating_mode: prefer caller/env; never pass bare None (resolves to Monitoring Only).
    import os as _os

    _mode = _os.environ.get("INFRAOPS_OPERATING_MODE")
    if _mode is not None and str(_mode).strip() == "":
        _mode = None
    policy_raw = _call(
        "resolver.domain.policies.advisory",
        "evaluate_advisory",
        {
            "emergency_stop": bool(emergency_stop),
            "unified_stop_active": bool(unified_stop_active),
            "recommend_recovery": True,
            "physical_writes_requested": False,
            "operating_mode": _mode,
        },
    )
    if hasattr(policy_raw, "as_dict") and callable(policy_raw.as_dict):
        policy = policy_raw.as_dict()
    elif isinstance(policy_raw, dict):
        policy = policy_raw
    else:
        policy = None
    if isinstance(policy, dict) and policy.get("allow_recommendation") is False:
        reason = str(policy.get("halt_reason") or "policy_halt")
        blocks.append(
            {
                "code": reason if reason != "ok" else "policy_halt",
                "detail": policy.get("detail")
                or "Advisory policy refused recovery recommendation.",
            }
        )
        claims.append(
            {
                "kind": "confirmed",
                "text": policy.get("detail")
                or "Domain advisory policy halted cascade recovery recommendation.",
                "source": "domain_policies_advisory",
            }
        )
    elif emergency_stop or unified_stop_active:
        blocks.append(
            {
                "code": "emergency_stop",
                "detail": "Emergency Stop / unified stop is active — recovery recommendations halt.",
            }
        )
        claims.append(
            {
                "kind": "confirmed",
                "text": "Emergency Stop blocks cascading recovery recommendations.",
                "source": "stop",
            }
        )

    if dns_peer_uncertain:
        blocks.append(
            {
                "code": "dns_peer_uncertain",
                "detail": "DNS peer protection marks surviving peer uncertain — refuse dual-path cascade.",
            }
        )
        claims.append(
            {
                "kind": "confirmed",
                "text": "DNS peer uncertainty blocks cascade-sensitive DNS remediations.",
                "source": "dns_peer_protection",
            }
        )

    conflicts = [c for c in (conflicting_plans or []) if isinstance(c, dict)]
    if conflicts:
        blocks.append(
            {
                "code": "conflicting_plans",
                "detail": f"{len(conflicts)} conflicting plan(s) present — refuse concurrent cascade actions.",
                "plans": [
                    {"id": c.get("id"), "target": c.get("target"), "phase": c.get("phase")}
                    for c in conflicts[:20]
                ],
            }
        )
        claims.append(
            {
                "kind": "confirmed",
                "text": "Conflicting recovery plans detected.",
                "source": "plans",
            }
        )

    if grafana_available is False:
        claims.append(
            {
                "kind": "confirmed",
                "text": "Grafana unavailable — not treated as healthy infrastructure.",
                "source": "grafana",
            }
        )
        # Observability gap raises risk but does not alone authorize anything.
        blocks.append(
            {
                "code": "grafana_unavailable",
                "detail": "Monitoring plane unavailable; cascade decisions require independent probes.",
            }
        )

    if http_status_ok is True:
        claims.append(
            {
                "kind": "confirmed",
                "text": "HTTP 200 alone is never sufficient verification for cascade clearance.",
                "source": "verification",
            }
        )

    if target and isinstance(dependencies, dict):
        # AUD-RC-04: analysis failure must not collapse to allowed via exception→None.
        try:
            impact = _call(
                "resolver.change_impact",
                "change_impact",
                target,
                dependencies,
                list(critical or []),
                list(management or []),
                operation_scope,
                monitoring=list(monitoring or []),
                recovery=list(recovery or []),
            )
        except Exception as exc:  # noqa: BLE001
            blocks.append(
                {
                    "code": "impact_invalid",
                    "detail": f"Blast-radius enrollment rejected: {type(exc).__name__}",
                }
            )
            impact = None

        if isinstance(impact, dict):
            depth = impact.get("cascading_depth")
            risk = impact.get("risk")
            claims.append(
                {
                    "kind": "confirmed",
                    "text": f"Blast radius risk={risk}, cascading_depth={depth}.",
                    "source": "change_impact",
                }
            )
            if risk in ("critical", "unknown") or (
                type(depth) in (int, float) and depth >= 3
            ):
                blocks.append(
                    {
                        "code": "blast_radius",
                        "detail": "Critical/unknown or deep cascading blast radius — fail closed.",
                        "impact": {
                            "risk": risk,
                            "cascading_depth": depth,
                            "affected": impact.get("affected"),
                            "critical_affected": impact.get("critical_affected"),
                            "recovery_capability_affected": impact.get(
                                "recovery_capability_affected"
                            ),
                        },
                    }
                )
            gate = _call(
                "resolver.change_impact",
                "impact_policy_gate",
                impact,
                management_verified is True,
            )
            if gate is not True:
                blocks.append(
                    {
                        "code": "impact_policy_gate",
                        "detail": "impact_policy_gate refused (management verification / risk).",
                    }
                )
        else:
            # _call swallowed errors as None — fail closed (advisory only; still no exec auth).
            blocks.append(
                {
                    "code": "impact_analysis_failed",
                    "detail": "Dependency/change-impact analysis unavailable — cascade unknown; refuse allow.",
                }
            )
            claims.append(
                {
                    "kind": "unknown",
                    "text": "Blast-radius analysis failed closed; advisory ≠ execution authority.",
                    "source": "change_impact",
                }
            )
            impact = None
    elif target:
        blocks.append(
            {
                "code": "dependencies_required",
                "detail": "Target supplied without enrolled dependency map — cascade unknown.",
            }
        )
        claims.append(
            {
                "kind": "unknown",
                "text": "Dependency map unavailable for target — cascade risk unknown.",
                "source": "change_impact",
            }
        )
    else:
        # AUD-R6-07 / R6 software: GET (and any no-target call) must not allow-by-default.
        # Advisory only — still execution_authorization false. Do not add blast-radius features.
        blocks.append(
            {
                "code": "incomplete_precheck",
                "detail": "No enrolled target and dependency map — cascade analysis not performed; refuse allow.",
            }
        )
        claims.append(
            {
                "kind": "unknown",
                "text": "Cascade precheck incomplete without target+dependencies; allowed is false.",
                "source": "cascade_protection",
            }
        )

    # Shared UX-19 packs: never treat Grafana resolve as verification.
    if isinstance(evidence_packs, dict):
        for pack in evidence_packs.get("packs") or []:
            if not isinstance(pack, dict):
                continue
            if pack.get("grafana_resolved_is_not_verification"):
                claims.append(
                    {
                        "kind": "confirmed",
                        "text": "Evidence pack asserts Grafana resolve ≠ independent verification.",
                        "source": "incident_evidence_pack",
                    }
                )
                break

    # JI-13 continuous verification — reuse recovery_verification (no parallel verifier).
    verification = None
    if plan_id or expected_probes is not None or observed_probes is not None:
        verification = _call(
            "resolver.application.use_cases.recovery_verification",
            "verify_recovery_outcome",
            plan_id=plan_id,
            expected_probes=expected_probes,
            observed_probes=observed_probes,
            emergency_stop=emergency_stop or unified_stop_active,
        )
        if isinstance(verification, dict):
            claims.append(
                {
                    "kind": "confirmed",
                    "text": (
                        "Independent recovery verification attached "
                        f"(verified={verification.get('verified')})."
                    ),
                    "source": "recovery_verification",
                }
            )
            if verification.get("verified") is not True:
                blocks.append(
                    {
                        "code": "verification_incomplete",
                        "detail": verification.get("reason") or "probe_evidence_incomplete",
                    }
                )
            if http_status_ok is True and verification.get("verified") is not True:
                blocks.append(
                    {
                        "code": "http_200_insufficient",
                        "detail": "HTTP 200 alone cannot clear continuous verification.",
                    }
                )

    # JI-11 diagnostic planner — reuse diagnostic_workflow_selection when enrolled.
    diagnostic = None
    if diagnostic_enrollment is not None and diagnostic_incident is not None:
        diagnostic = _call(
            "resolver.diagnostic_workflow_selection",
            "select_diagnostic_workflow",
            diagnostic_enrollment,
            diagnostic_incident,
            diagnostic_evidence or {},
        )
        if isinstance(diagnostic, dict):
            claims.append(
                {
                    "kind": "confirmed",
                    "text": (
                        "Diagnostic workflow selection attached "
                        f"(mode={diagnostic.get('mode') or 'unknown'})."
                    ),
                    "source": "diagnostic_workflow_selection",
                }
            )
            if emergency_stop or unified_stop_active:
                diagnostic = {
                    **diagnostic,
                    "halted": True,
                    "halt_reason": "emergency_stop",
                    "authority": "none",
                }

    allowed = not blocks
    ji11_ran = isinstance(diagnostic, dict)
    ji13_ran = isinstance(verification, dict)
    # P2-A: typed RecoveryPlan contract when a plan_id is in scope (authority stays none).
    domain_plan = None
    if plan_id:
        domain_plan = _call(
            "resolver.domain.contracts.catalog",
            "RecoveryPlan",
            id=str(plan_id),
            incident_id=str((diagnostic_incident or {}).get("id") or plan_id),
            objective="cascade_protection_precheck",
            lifecycle="draft",
            authority="none",
        )
        if domain_plan is not None and hasattr(domain_plan, "id"):
            domain_plan = {
                "id": domain_plan.id,
                "incident_id": domain_plan.incident_id,
                "objective": domain_plan.objective,
                "lifecycle": domain_plan.lifecycle,
                "authority": domain_plan.authority,
                "schema_version": domain_plan.schema_version,
            }
        else:
            domain_plan = None
    payload = {
        "ok": True,
        "feature": "JI-15",
        "allowed": allowed,
        "blocked": not allowed,
        "blocks": blocks,
        "claims": claims,
        "impact": impact,
        "verification": verification,
        "diagnostic": diagnostic,
        "domain_plan": domain_plan,
        "policy": policy if isinstance(policy, dict) else None,
        "recovery_recommendation": (
            "proceed_with_independent_verification" if allowed else "halt_cascade_sensitive_actions"
        ),
        "http_200_is_not_verification": True,
        "grafana_unavailable_means_healthy": False,
        "execution_authorization": False,
        "authority": "none",
        "invented_data": False,
        "physical_writes": False,
        "parallel_db": False,
        "parallel_authorities": False,
        "ji_contract": "ux19_ji_shared_v1",
        "observed_at": now,
    }
    _cap = "resolver.domain.contracts.capability"
    runs = [
        _call(
            _cap,
            "capability_feature_run",
            "JI-11",
            ran=ji11_ran,
            detail="diagnostic_workflow_selection" if ji11_ran else "diagnostic enrollment+incident not supplied",
        ),
        _call(
            _cap,
            "capability_feature_run",
            "JI-13",
            ran=ji13_ran,
            detail="verify_recovery_outcome" if ji13_ran else "verification probes not supplied",
        ),
    ]
    runs = [r for r in runs if isinstance(r, dict)]
    stamped = _call(_cap, "capability_apply_stamp", payload, runs)
    return stamped if isinstance(stamped, dict) else payload
