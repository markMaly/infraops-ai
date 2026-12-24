"""JARVIS self-healing pipeline against disposable lab observations.

Lab injection stays outside this module. Diagnosis, policy, sandbox
execution, verification, rollback, and incident memory run through
existing INT-003 components. Command success is never recovery.
"""
from __future__ import annotations

import time
from typing import Any, Callable, Mapping, Sequence

from resolver.application.ports.self_healing import HealIncidentClaimConflict
from resolver.application.use_cases.self_healing_detection import HealDetectionService
from resolver.application.use_cases.self_healing_sandbox_lifecycle import (
    SandboxLifecycleResult,
    SelfHealSandboxLifecycle,
)
from resolver.domain.contracts.self_healing import new_heal_observation
from resolver.domain.contracts.self_healing_events import heal_detected_event
from resolver.rca_engine import rca_assess


def fingerprint_for(*, scenario: str, subject: str) -> str:
    return f"{scenario}:{subject}"


def rca_context_for(snapshot: Mapping[str, Any], *, scenario: str) -> dict[str, Any]:
    """Map live lab telemetry into rca_assess context. Empty when unmatched."""
    context: dict[str, Any] = {
        "monitoring_evidence": [],
        "log_evidence": {"status": "unavailable", "patterns": []},
        "root_cause_candidates": [],
        "similar_incidents": [],
        "verified_repairs": [],
    }
    evidence = snapshot.get("evidence") if isinstance(snapshot.get("evidence"), Mapping) else {}
    if scenario == "dns_failure" or snapshot.get("subject") == "dns":
        context["wan_recovery"] = {"status": "dns_failure_suspected"}
    if scenario == "dependency_outage" or snapshot.get("subject") in {"http-dep", "redis"}:
        context["root_cause_candidates"] = [{"reason": "enrolled_upstream_dependency"}]
        context["fibaro_recovery"] = {"status": "upstream_dependency_failed"}
    if scenario == "container_crash":
        inspect = evidence.get("inspect") if isinstance(evidence.get("inspect"), Mapping) else {}
        if inspect.get("running") is False:
            context["log_evidence"] = {
                "status": "observed",
                "patterns": [{"category": "process_crash", "before_onset": 1}],
            }
    if scenario == "monitoring_outage" or snapshot.get("subject") == "prometheus":
        context["monitoring_evidence"] = [{"source": "capacity", "status": "unavailable"}]
    if scenario in {"network_latency", "packet_loss"}:
        context["network_recovery"] = {"status": "physical_link_down"}
    return context


class SelfHealLabPipeline:
    """Observation → detect → EDA → INT-003 lifecycle → incident memory."""

    def __init__(
        self,
        *,
        lifecycle: SelfHealSandboxLifecycle,
        monitor: Any,
        incident_memory: Any,
        event_store: Any,
        event_bus: Any | None = None,
        detector: HealDetectionService | None = None,
        budgets: Any | None = None,
        stop_check: Callable[[], bool] | None = None,
    ):
        self._lifecycle = lifecycle
        self._monitor = monitor
        self._memory = incident_memory
        self._event_store = event_store
        self._bus = event_bus
        self._detector = detector or HealDetectionService()
        self._budgets = budgets
        self._stop_check = stop_check

    def observe(self, subject: str) -> dict[str, Any]:
        snap = self._monitor.snapshot(subject)
        if not isinstance(snap, Mapping):
            return {
                "subject": subject,
                "status": "unknown",
                "healthy": False,
                "missing_evidence": True,
                "fabricated": False,
            }
        return dict(snap)

    def handle_snapshot(
        self,
        snapshot: Mapping[str, Any],
        *,
        scenario: str,
        expected_probes: Sequence[str],
        emergency_stop: bool = False,
        operating_mode: str | int | None = "1",
        idempotency_key: str | None = None,
        require_memory_persist: bool = True,
    ) -> dict[str, Any]:
        started = time.monotonic()
        subject = str(snapshot.get("subject") or "")
        status = str(snapshot.get("status") or "unknown")
        source = str(snapshot.get("source") or "lab_monitor")
        symptoms = tuple(snapshot.get("symptoms") or ())
        observation = new_heal_observation(
            subject=subject,
            source=source,
            status=status,
            evidence_class="observed",
            symptoms=symptoms,
            attributes={
                "invented_data": False,
                "rca_context": rca_context_for(snapshot, scenario=scenario),
                "recurrence": False,
                "scenario": scenario,
                "lab_evidence": dict(snapshot.get("evidence") or {}),
            },
        )
        signal = self._detector.detect(observation)
        detection_at = time.monotonic()
        key = idempotency_key or f"lab-heal:{scenario}:{observation.id}"
        fingerprint = fingerprint_for(scenario=scenario, subject=subject)

        if snapshot.get("missing_evidence") is True or status in {"unknown", "missing"}:
            return {
                "ok": False,
                "reason": "missing_monitoring_evidence",
                "verified": False,
                "command_ok_is_not_recovery": True,
                "observation": dict(snapshot),
                "signal": {"disposition": signal.disposition, "kind": signal.kind, "reason": signal.reason},
                "timings_ms": {"detection": round((detection_at - started) * 1000, 3)},
                "physical_writes": False,
                "fabricated": False,
            }

        if signal.disposition != "detect":
            return {
                "ok": False,
                "reason": signal.reason or signal.disposition,
                "verified": False,
                "detected": False,
                "observation": dict(snapshot),
                "physical_writes": False,
                "fabricated": False,
            }

        prior = self._memory.prior_resolved(fingerprint)
        existing_receipt = self._memory.receipt(key)
        if existing_receipt is not None:
            delivery = self._memory.record_delivery(
                idempotency_key=key,
                incident_id=str(existing_receipt.get("incident_id")),
            )
            existing = self._memory.get(str(delivery.get("incident_id")))
            terminal = bool(existing and existing.get("status") in {
                "resolved", "failed", "rolled_back",
            })
            if not terminal:
                return {
                    "ok": False,
                    "reason": "incident_reconciliation_required",
                    "duplicate": True,
                    "duplicate_side_effects": 0,
                    "incident": existing,
                    "verified": False,
                    "physical_writes": False,
                    "fabricated": False,
                    "production_go": False,
                }
            return {
                "ok": bool(existing and existing.get("verified")),
                "reason": "duplicate_event_delivery",
                "duplicate": True,
                "duplicate_side_effects": 0,
                "incident": existing,
                "verified": bool(existing and existing.get("verified")),
                "command_ok_is_not_recovery": True,
                "physical_writes": False,
                "fabricated": False,
            }
        try:
            incident = self._memory.open_incident(
                fingerprint=fingerprint,
                subject=subject,
                scenario=scenario,
                observation_id=observation.id,
                idempotency_key=key,
                evidence={"snapshot_status": status, "symptoms": list(symptoms)},
                claim_delivery=True,
            )
        except HealIncidentClaimConflict:
            receipt = self._memory.receipt(key)
            if receipt is None:
                raise
            existing = self._memory.get(str(receipt.get("incident_id")))
            if existing is None or existing.get("fingerprint") != fingerprint:
                raise
            return {
                "ok": False,
                "reason": "incident_reconciliation_required",
                "duplicate": True,
                "duplicate_side_effects": 0,
                "incident": existing,
                "verified": False,
                "physical_writes": False,
                "fabricated": False,
                "production_go": False,
            }
        delivery = {"duplicate": False, "incident_id": incident["id"]}
        event = heal_detected_event(
            subject=subject,
            signal_id=signal.id,
            kind=signal.kind,
            correlation_id=str(incident["id"]),
            idempotency_key=key,
            payload={
                "scenario": scenario,
                "incident_id": incident["id"],
                "duplicate": bool(delivery.get("duplicate")),
            },
        )
        if self._bus is not None:
            if getattr(self._bus, "persist_on_publish", False) is not True:
                raise RuntimeError("atomic_event_publish_required")
            appended = self._bus.publish(event)
            if appended.get("ok") is not True or appended.get("atomic") is not True:
                raise RuntimeError("heal_detection_publish_failed")
        else:
            appended = self._event_store.append(event)

        assessment = rca_assess(
            rca_context_for(snapshot, scenario=scenario),
            [],
            bool(prior),
        )
        diagnosis_at = time.monotonic()
        result: SandboxLifecycleResult = self._lifecycle.run(
            observation,
            emergency_stop=emergency_stop or bool(self._stop_check and self._stop_check()),
            operating_mode=operating_mode,
            expected_probes=list(expected_probes),
            require_memory_persist=require_memory_persist,
        )
        if self._budgets is not None:
            self._budgets.record_attempt(subject)
        recovered_at = time.monotonic()
        verified = bool(result.verified)
        rolled_back = bool(result.rolled_back)
        if verified:
            terminal = "resolved"
        elif rolled_back:
            terminal = "rolled_back"
        else:
            terminal = "failed"
        resolved = self._memory.resolve_incident(
            incident_id=str(incident["id"]),
            verified=verified,
            rolled_back=rolled_back,
            status=terminal,
            evidence={
                "run_id": result.run_id,
                "rca": assessment,
                "lifecycle": result.as_dict(),
            },
        )
        return {
            "ok": verified,
            "reason": result.halt_reason or ("verified" if verified else "not_verified"),
            "verified": verified,
            "rolled_back": rolled_back,
            "detected": True,
            "duplicate": False,
            "incident": {**dict(incident), **dict(resolved), "recurrence": bool(prior)},
            "lifecycle": result.as_dict(),
            "rca": assessment,
            "event_append": appended,
            "observation_id": observation.id,
            "signal_id": signal.id,
            "signal_kind": signal.kind,
            "command_ok_is_not_recovery": True,
            "timings_ms": {
                "detection": round((detection_at - started) * 1000, 3),
                "diagnosis": round((diagnosis_at - detection_at) * 1000, 3),
                "recovery": round((recovered_at - diagnosis_at) * 1000, 3),
                "total": round((recovered_at - started) * 1000, 3),
            },
            "physical_writes": False,
            "fabricated": False,
            "production_go": False,
        }
