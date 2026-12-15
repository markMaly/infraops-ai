"""P2-G event-driven recovery sandbox — simulated E2E pipeline.

Pipeline:
  Anomaly → persist/publish → incident consumer → incident event → diagnostic →
  recovery plan → policy evaluate → simulated recovery → verification → projections.

Physical writes are always false. Admission is never auto-granted by the bus.
Replay and duplicate drains must not cause unauthorized/duplicate physical action.
"""
from __future__ import annotations

import time
import uuid
from typing import Any, Callable, Mapping


def _evt(
    *,
    type: str,
    source: str,
    subject: str,
    correlation_id: str,
    causation_id: str | None = None,
    idempotency_key: str | None = None,
    payload: Mapping[str, Any] | None = None,
    observed_at: float | None = None,
) -> dict[str, Any]:
    builder = None
    try:
        from resolver.domain.contracts.events import infrastructure_event

        builder = infrastructure_event
    except Exception:
        builder = None
    if builder is None:
        return {
            "type": type,
            "source": source,
            "subject": subject,
            "observed_at": float(time.time() if observed_at is None else observed_at),
            "evidence_class": "synthetic",
            "authority": "none",
            "event_id": uuid.uuid4().hex,
            "correlation_id": correlation_id,
            "causation_id": causation_id,
            "idempotency_key": idempotency_key,
            "schema_version": "infra-event-v2",
            "payload": dict(payload or {}),
        }
    return dict(
        builder(
            type=type,
            source=source,
            subject=subject,
            observed_at=observed_at,
            evidence_class="synthetic",
            authority="none",
            correlation_id=correlation_id,
            causation_id=causation_id,
            idempotency_key=idempotency_key,
            payload=payload,
        )
    )


def _enforce(request: Mapping[str, Any]) -> Mapping[str, Any]:
    try:
        from resolver.domain.policies.enforcement import evaluate_and_enforce

        return evaluate_and_enforce(request).as_dict()
    except Exception as exc:
        return {
            "allow": False,
            "halt_reason": "fail_closed",
            "detail": str(exc),
            "allow_physical": False,
            "execution_authorization": False,
            "requires_admission": False,
        }


class EventDrivenRecoverySandbox:
    """Hermetic E2E sandbox for P2-G event-driven recovery (simulated only)."""

    def __init__(
        self,
        *,
        event_store: Any,
        event_bus: Any,
        drain: Callable[..., Mapping[str, Any]] | None = None,
    ):
        self.store = event_store
        self.bus = event_bus
        self._drain = drain or (lambda **kw: self.bus.drain_outbox(**kw))
        self.state: dict[str, Any] = {
            "incidents": {},
            "diagnostics": {},
            "plans": {},
            "recoveries": {},
            "verifications": {},
            "physical_actions": [],
            "policy_decisions": [],
            "handler_calls": {},
        }
        self._wired = False

    def wire_consumers(self) -> dict[str, Any]:
        if self._wired:
            return {"ok": True, "status": "already_wired"}

        def _bump(name: str) -> int:
            calls = self.state["handler_calls"]
            calls[name] = int(calls.get(name) or 0) + 1
            return int(calls[name])

        def on_anomaly(event: Mapping[str, Any]) -> dict[str, Any]:
            _bump("anomaly")
            subject = str(event.get("subject") or "unknown")
            corr = str(event.get("correlation_id") or subject)
            incident_id = f"inc-{subject}"
            self.state["incidents"][incident_id] = {
                "subject": subject,
                "correlation_id": corr,
                "from_event": event.get("event_id"),
            }
            incident = _evt(
                type="incident.detected",
                source="sandbox.incident_consumer",
                subject=incident_id,
                correlation_id=corr,
                causation_id=str(event.get("event_id") or ""),
                idempotency_key=f"incident:{corr}:{subject}",
                payload={"anomaly_type": (event.get("payload") or {}).get("anomaly_type")},
            )
            return {"ok": True, "publish": self.bus.publish(incident), "stage": "incident"}

        def on_incident(event: Mapping[str, Any]) -> dict[str, Any]:
            _bump("incident")
            subject = str(event.get("subject") or "unknown")
            corr = str(event.get("correlation_id") or subject)
            diag_id = f"diag-{subject}"
            self.state["diagnostics"][diag_id] = {"incident": subject, "correlation_id": corr}
            diagnostic = _evt(
                type="diagnostic.completed",
                source="sandbox.diagnostic_consumer",
                subject=diag_id,
                correlation_id=corr,
                causation_id=str(event.get("event_id") or ""),
                idempotency_key=f"diagnostic:{corr}:{subject}",
                payload={"root_cause": "simulated_link_flap"},
            )
            return {"ok": True, "publish": self.bus.publish(diagnostic), "stage": "diagnostic"}

        def on_diagnostic(event: Mapping[str, Any]) -> dict[str, Any]:
            _bump("diagnostic")
            subject = str(event.get("subject") or "unknown")
            corr = str(event.get("correlation_id") or subject)
            plan_id = f"plan-{subject}"
            self.state["plans"][plan_id] = {"diagnostic": subject, "correlation_id": corr}
            plan = _evt(
                type="recovery.plan",
                source="sandbox.plan_consumer",
                subject=plan_id,
                correlation_id=corr,
                causation_id=str(event.get("event_id") or ""),
                idempotency_key=f"plan:{corr}:{subject}",
                payload={"actions": ["restart_interface_simulated"], "physical_writes_requested": False},
            )
            return {"ok": True, "publish": self.bus.publish(plan), "stage": "plan"}

        def on_plan(event: Mapping[str, Any]) -> dict[str, Any]:
            """Mutating consumer: policy gate + simulated recovery only."""
            _bump("plan")
            subject = str(event.get("subject") or "unknown")
            corr = str(event.get("correlation_id") or subject)
            payload = dict(event.get("payload") or {})
            decision = _enforce(
                {
                    "intent": "recover",
                    "operating_mode": "autonomous",
                    "emergency_stop": False,
                    "unified_stop_active": False,
                    "freeze_intact": True,
                    "physical_writes_requested": False,
                    "path_kind": "primary",
                    "evidence_age_seconds": 0,
                    "budget_remaining": 1,
                    "in_maintenance_window": True,
                    "device_authorized": True,
                    "action_authorized": True,
                    "blast_radius_ok": True,
                    "enrollment_ok": True,
                    "fencing_ok": True,
                }
            )
            self.state["policy_decisions"].append(decision)
            if decision.get("allow_physical") or decision.get("execution_authorization"):
                raise RuntimeError("bus_must_not_authorize_physical")
            if not decision.get("allow"):
                return {
                    "ok": False,
                    "stage": "policy",
                    "decision": decision,
                    "physical_writes": False,
                }
            recovery_id = f"rec-{subject}"
            self.state["recoveries"][recovery_id] = {
                "plan": subject,
                "simulated": True,
                "physical_writes": False,
                "requires_admission": decision.get("requires_admission"),
            }
            self.state["physical_actions"].append(
                {
                    "kind": "simulated_recovery",
                    "plan": subject,
                    "physical_writes": False,
                    "authorized": False,
                }
            )
            recovery = _evt(
                type="recovery.simulated",
                source="sandbox.recovery_consumer",
                subject=recovery_id,
                correlation_id=corr,
                causation_id=str(event.get("event_id") or ""),
                idempotency_key=f"recovery:{corr}:{subject}",
                payload={
                    "simulated": True,
                    "physical_writes_requested": False,
                    "actions": payload.get("actions") or [],
                },
            )
            return {
                "ok": True,
                "publish": self.bus.publish(recovery),
                "stage": "simulated_recovery",
                "decision": decision,
                "physical_writes": False,
            }

        def on_recovery(event: Mapping[str, Any]) -> dict[str, Any]:
            _bump("recovery")
            subject = str(event.get("subject") or "unknown")
            corr = str(event.get("correlation_id") or subject)
            ver_id = f"ver-{subject}"
            self.state["verifications"][ver_id] = {
                "recovery": subject,
                "verified": True,
                "http_200_is_not_verification": True,
            }
            verification = _evt(
                type="recovery.outcome",
                source="sandbox.verification_consumer",
                subject=ver_id,
                correlation_id=corr,
                causation_id=str(event.get("event_id") or ""),
                idempotency_key=f"verify:{corr}:{subject}",
                payload={"verified": True, "simulated": True, "physical_writes": False},
            )
            return {"ok": True, "publish": self.bus.publish(verification), "stage": "verification"}

        def on_outcome(event: Mapping[str, Any]) -> dict[str, Any]:
            _bump("outcome")
            return {"ok": True, "stage": "terminal", "event_id": event.get("event_id")}

        regs = [
            self.bus.register_consumer(
                consumer_id="incident_from_anomaly",
                group="sandbox",
                event_types=["anomaly.detected"],
                handler=on_anomaly,
                idempotency_key="sandbox:incident_from_anomaly",
                mutates=False,
            ),
            self.bus.register_consumer(
                consumer_id="diagnostic_from_incident",
                group="sandbox",
                event_types=["incident.detected"],
                handler=on_incident,
                idempotency_key="sandbox:diagnostic_from_incident",
                mutates=False,
            ),
            self.bus.register_consumer(
                consumer_id="plan_from_diagnostic",
                group="sandbox",
                event_types=["diagnostic.completed"],
                handler=on_diagnostic,
                idempotency_key="sandbox:plan_from_diagnostic",
                mutates=False,
            ),
            self.bus.register_consumer(
                consumer_id="recovery_from_plan",
                group="sandbox",
                event_types=["recovery.plan"],
                handler=on_plan,
                idempotency_key="sandbox:recovery_from_plan",
                mutates=True,
                kind="simulation",
            ),
            self.bus.register_consumer(
                consumer_id="verify_from_recovery",
                group="sandbox",
                event_types=["recovery.simulated"],
                handler=on_recovery,
                idempotency_key="sandbox:verify_from_recovery",
                mutates=False,
            ),
            self.bus.register_consumer(
                consumer_id="terminal_outcome",
                group="sandbox",
                event_types=["recovery.outcome"],
                handler=on_outcome,
                idempotency_key="sandbox:terminal_outcome",
                mutates=False,
            ),
        ]
        self._wired = True
        return {"ok": True, "registrations": regs}

    def inject_anomaly(
        self,
        *,
        subject: str,
        correlation_id: str | None = None,
        anomaly_type: str = "link_down",
        idempotency_key: str | None = None,
        observed_at: float | None = None,
    ) -> dict[str, Any]:
        corr = correlation_id or f"corr-{subject}"
        event = _evt(
            type="anomaly.detected",
            source="sandbox.injector",
            subject=subject,
            correlation_id=corr,
            idempotency_key=idempotency_key or f"anomaly:{corr}:{subject}",
            observed_at=observed_at,
            payload={"anomaly_type": anomaly_type, "physical_writes_requested": False},
        )
        published = self.bus.publish(event)
        return {"event": event, "publish": published}

    def inject_anomalies(
        self,
        *,
        count: int,
        subject_prefix: str = "dev",
        start_index: int = 0,
    ) -> dict[str, Any]:
        results = []
        for i in range(int(count)):
            idx = start_index + i
            subject = f"{subject_prefix}-{idx}"
            results.append(
                self.inject_anomaly(
                    subject=subject,
                    correlation_id=f"corr-{subject}",
                    idempotency_key=f"anomaly:corr-{subject}:{subject}",
                    observed_at=float(idx),
                )
            )
        return {"ok": True, "count": len(results), "results": results}

    def pump(self, *, rounds: int = 50, max_batch: int = 200) -> dict[str, Any]:
        """Drain outbox repeatedly until idle or rounds exhausted (cascade publish)."""
        drains = []
        for _ in range(max(1, int(rounds))):
            if getattr(self.bus, "_shutdown", None) is not None and self.bus._shutdown.is_set():
                break
            out = dict(self._drain(max_batch=max_batch))
            drains.append(out)
            if int(out.get("claimed") or 0) == 0:
                break
        return {
            "ok": True,
            "rounds": len(drains),
            "drains": drains,
            "physical_writes": False,
            "execution_authorization": False,
        }

    def rebuild_projections(self) -> dict[str, Any]:
        out = {}
        for name in ("infrastructure", "incident", "policy", "execution"):
            out[name] = self.store.rebuild_projection(name)
        return out

    def run_pipeline(
        self,
        *,
        anomaly_count: int = 1,
        subject_prefix: str = "dev",
        pump_rounds: int = 80,
    ) -> dict[str, Any]:
        self.wire_consumers()
        injected = self.inject_anomalies(count=anomaly_count, subject_prefix=subject_prefix)
        pumped = self.pump(rounds=pump_rounds)
        projections = self.rebuild_projections()
        store_count = sum(1 for _ in self.store.iter_since(sequence=0, batch_size=500))
        return {
            "ok": True,
            "feature": "P2-G",
            "injected": injected["count"],
            "store_events": store_count,
            "handler_calls": dict(self.state["handler_calls"]),
            "incidents": len(self.state["incidents"]),
            "diagnostics": len(self.state["diagnostics"]),
            "plans": len(self.state["plans"]),
            "recoveries": len(self.state["recoveries"]),
            "verifications": len(self.state["verifications"]),
            "physical_actions": list(self.state["physical_actions"]),
            "policy_decisions": list(self.state["policy_decisions"]),
            "pump": pumped,
            "projections": {
                k: {"count": v.get("count"), "last_sequence": v.get("last_sequence")}
                for k, v in projections.items()
            },
            "authority": "none",
            "execution_authorization": False,
            "physical_writes": False,
            "metrics": self.bus.metrics() if hasattr(self.bus, "metrics") else {},
        }


def run_event_driven_recovery_sandbox(
    *,
    event_store: Any,
    event_bus: Any,
    anomaly_count: int = 1,
    subject_prefix: str = "dev",
) -> dict[str, Any]:
    """Functional entry for composition / tests."""
    sandbox = EventDrivenRecoverySandbox(event_store=event_store, event_bus=event_bus)
    return sandbox.run_pipeline(anomaly_count=anomaly_count, subject_prefix=subject_prefix)
