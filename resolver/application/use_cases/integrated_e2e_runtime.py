"""Integrated E2E scenarios 1–14 (FIX-132) — application orchestration only.

Composition (SqliteEventBus, twin store, HTTP dispatch, hermetic fleet stubs)
lives in ``resolver.bootstrap.integrated_e2e``. This module never imports
bootstrap, infrastructure, or presentation. Missing INT contracts stay
DEPENDENCY_BLOCKED; physical writes stay false; never fabricate success.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Mapping, Protocol, Sequence

from resolver.application.orchestration.runtime_integration import (
    emergency_stop_blocks_mutations,
)
from resolver.application.use_cases.digital_twin_platform import DigitalTwinPlatform
from resolver.application.use_cases.event_driven_recovery_sandbox import (
    EventDrivenRecoverySandbox,
)
from resolver.application.use_cases.network_intelligence import NetworkIntelligenceService
from resolver.application.use_cases.twin_predictive_adapters import (
    TwinPredictiveAdapter,
    assert_no_fabricated_twin_forecast,
)
from resolver.domain.contracts.events import infrastructure_event


SCENARIO_CATALOG: tuple[dict[str, str], ...] = (
    {"id": "1", "name": "wan_outage", "int": "INT-002"},
    {"id": "2", "name": "dns_failure_simulated_recovery", "int": "INT-001"},
    {"id": "3", "name": "switch_ap_blast_radius", "int": "INT-001"},
    {"id": "4", "name": "qnap_to_plex", "int": "INT-004"},
    {"id": "5", "name": "fibaro_correlation", "int": "INT-H"},
    {"id": "6", "name": "capacity_prediction", "int": "INT-001"},
    {"id": "7", "name": "failed_remediation_rollback", "int": "INT-003"},
    {"id": "8", "name": "successful_sandbox_memory", "int": "INT-003"},
    {"id": "9", "name": "backup_corruption_restore_rehearsal", "int": "INT-005"},
    {"id": "10", "name": "ai_provider_fallback", "int": "INT-G"},
    {"id": "11", "name": "estop_pending_recovery", "int": "Phase2"},
    {"id": "12", "name": "process_crash_durable_recovery", "int": "Phase2"},
    {"id": "13", "name": "unauthorized_api_isolation", "int": "Phase8"},
    {"id": "14", "name": "ui_integrated_incident_evidence", "int": "INT-I"},
)


class EventBusPortLike(Protocol):
    def publish(
        self, event: Mapping[str, object], **kwargs: object
    ) -> Mapping[str, object]: ...


class EventStorePortLike(Protocol):
    """Opaque Phase-2 event store — concrete SqliteEventStore from bootstrap."""


class TwinPlatformFactory(Protocol):
    def __call__(self) -> DigitalTwinPlatform: ...


class TwinHttpDispatchPort(Protocol):
    """Presentation twin HTTP dispatch — injected by bootstrap composition."""

    def __call__(
        self,
        path: str,
        *,
        method: str = "GET",
        query: Mapping[str, str] | None = None,
        body: Mapping[str, object] | None = None,
        platform_factory: TwinPlatformFactory | None = None,
        memory_factory: object | None = None,
        predictive_adapter_factory: object | None = None,
        authorized: bool = False,
    ) -> tuple[int, Mapping[str, object]]: ...


class CloseHookPort(Protocol):
    def __call__(self) -> None: ...


@dataclass(frozen=True)
class ScenarioResult:
    scenario_id: str
    name: str
    status: str  # PASSED | DEPENDENCY_BLOCKED | UNAVAILABLE | FAILED
    detail: str
    evidence: Mapping[str, object] = field(default_factory=dict)
    physical_writes: bool = False
    authority: str = "none"
    invented_data: bool = False

    def as_dict(self) -> dict[str, object]:
        return {
            "scenario_id": self.scenario_id,
            "name": self.name,
            "status": self.status,
            "detail": self.detail,
            "evidence": dict(self.evidence),
            "physical_writes": self.physical_writes,
            "authority": self.authority,
            "invented_data": self.invented_data,
        }


class IntegratedE2ERuntime:
    """Combined isolated runtime — deps injected by bootstrap composition root."""

    def __init__(
        self,
        *,
        event_bus: EventBusPortLike,
        event_store: EventStorePortLike,
        twin: DigitalTwinPlatform,
        predictive: TwinPredictiveAdapter,
        network: NetworkIntelligenceService,
        sandbox: EventDrivenRecoverySandbox,
        twin_http_dispatch: TwinHttpDispatchPort,
        close_hook: CloseHookPort | None = None,
        bus_name: str = "SqliteEventBus",
        capacity_target: tuple[str, str] | None = None,
    ) -> None:
        self.bus = event_bus
        self.store = event_store
        self.twin = twin
        self.predictive = predictive
        self._capacity_target = capacity_target
        self.network = network
        self.sandbox = sandbox
        self._twin_http_dispatch = twin_http_dispatch
        self._close_hook = close_hook
        self._bus_name = bus_name
        self._reconciled = False

    def close(self) -> None:
        if self._close_hook is not None:
            self._close_hook()

    def __enter__(self) -> "IntegratedE2ERuntime":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def ensure_reconciled(self, *, now: float | None = None) -> Mapping[str, object]:
        if self._reconciled:
            return {"ok": True, "cached": True}
        result = self.twin.reconcile(now=now or time.time())
        self._reconciled = True
        return result

    def _blocked(self, scenario_id: str, name: str, reason: str) -> ScenarioResult:
        return ScenarioResult(
            scenario_id=scenario_id,
            name=name,
            status="DEPENDENCY_BLOCKED",
            detail=reason,
            evidence={"awaiting": reason, "bus": self._bus_name},
        )

    def run_scenario(self, scenario_id: str, *, now: float | None = None) -> ScenarioResult:
        stamp = now or time.time()
        meta = next((s for s in SCENARIO_CATALOG if s["id"] == str(scenario_id)), None)
        if meta is None:
            return ScenarioResult(
                scenario_id=str(scenario_id),
                name="unknown",
                status="FAILED",
                detail="unknown_scenario",
            )
        runners: dict[str, object] = {
            "1": self._sc1_wan_outage,
            "2": self._sc2_dns_recovery,
            "3": self._sc3_blast_radius,
            "4": self._sc4_qnap_plex,
            "5": self._sc5_fibaro,
            "6": self._sc6_capacity,
            "7": self._sc7_failed_remediation,
            "8": self._sc8_sandbox_memory,
            "9": self._sc9_backup_restore,
            "10": self._sc10_ai_fallback,
            "11": self._sc11_estop,
            "12": self._sc12_crash_recovery,
            "13": self._sc13_unauthorized_api,
            "14": self._sc14_ui_evidence,
        }
        runner = runners[meta["id"]]
        assert callable(runner)
        return runner(stamp)

    def run_all(self, *, now: float | None = None) -> list[ScenarioResult]:
        stamp = now or time.time()
        return [self.run_scenario(s["id"], now=stamp) for s in SCENARIO_CATALOG]

    def _sc1_wan_outage(self, now: float) -> ScenarioResult:
        twin_ctx = self.network.path_loss_context(wan_path="bernolakovo-wan", now=now)
        readiness = str(getattr(twin_ctx, "readiness", "") or "")
        if readiness in {"DEPENDENCY_BLOCKED", "blocked", "BLOCKED"} or (
            readiness == "unavailable" and getattr(twin_ctx, "reason", "") == "twin_adapter_not_wired"
        ):
            return self._blocked(
                "1",
                "wan_outage",
                "INT-002 Network Twin/Memory adapters not yet evidence-wired",
            )
        evidence = twin_ctx.__dict__ if hasattr(twin_ctx, "__dict__") else {"ctx": str(twin_ctx)}
        if not evidence.get("evidence_ids") and not evidence.get("observed_path"):
            return ScenarioResult(
                scenario_id="1",
                name="wan_outage",
                status="UNAVAILABLE",
                detail="wan_outage_evidence_incomplete",
                evidence={"twin_ctx": evidence},
            )
        return ScenarioResult(
            scenario_id="1",
            name="wan_outage",
            status="PASSED",
            detail="wan_path_loss_evidence_based",
            evidence={"twin_ctx": evidence},
        )

    def _sc2_dns_recovery(self, now: float) -> ScenarioResult:
        self.ensure_reconciled(now=now)
        deg = infrastructure_event(
            type="device.health",
            source="integrated_e2e",
            subject="technitium_dns",
            observed_at=now,
            evidence_class="observed",
            payload={"status": "degraded", "scenario": "2"},
            idempotency_key=f"e2e-dns-deg-{int(now)}",
        )
        pub = self.bus.publish(deg)
        impact = self.twin.incident_impact_analysis("e2e-dns-2", ["technitium_dns"])
        ok = bool(pub.get("published") or pub.get("appended")) and impact.get("authority") == "none"
        return ScenarioResult(
            scenario_id="2",
            name="dns_failure_simulated_recovery",
            status="PASSED" if ok and not impact.get("physical_writes") else "FAILED",
            detail="dns_degraded_published_and_twin_impact_simulated",
            evidence={
                "publish": dict(pub) if isinstance(pub, Mapping) else {"raw": str(pub)},
                "impact": impact,
                "bus": self._bus_name,
            },
        )

    def _sc3_blast_radius(self, now: float) -> ScenarioResult:
        self.ensure_reconciled(now=now)
        blast = self.twin.blast_radius("mikrotik_crs328", scope="connectivity")
        ok = (
            blast.get("authority") == "none"
            and blast.get("simulation_only") is True
            and blast.get("physical_writes") is False
            and blast.get("risk") in {"critical", "elevated", "limited", "unknown"}
        )
        return ScenarioResult(
            scenario_id="3",
            name="switch_ap_blast_radius",
            status="PASSED" if ok else "FAILED",
            detail="twin_blast_radius_simulation",
            evidence={"blast": blast},
        )

    def _sc4_qnap_plex(self, now: float) -> ScenarioResult:
        return self._blocked(
            "4", "qnap_to_plex", "INT-004 QNAP/Plex observations not connected",
        )

    def _qnap_plex_impact(self, now: float) -> ScenarioResult:
        self.ensure_reconciled(now=now)
        impact = self.twin.incident_impact_analysis("e2e-qnap-4", ["qnap_ts673a"])
        # Graph identifiers are opaque. Resolve the adapter in the same registry.
        plex = self.twin.registry.get_by_adapter("plex")
        nas = self.twin.registry.get_by_adapter("qnap_ts673a")
        has_plex = (
            plex is not None and nas is not None
            and nas.asset.id in (impact.get("origin_asset_ids") or ())
            and plex.asset.id in (impact.get("impacted_asset_ids") or ())
            and (impact.get("blast") or {}).get("simulation_only") is True
            and impact.get("physical_writes") is False
            and impact.get("authority") == "none"
        )
        if not has_plex:
            return self._blocked(
                "4",
                "qnap_to_plex",
                "QNAP to Plex dependency missing in isolated Twin",
            )
        return ScenarioResult(
            scenario_id="4",
            name="qnap_to_plex",
            status="PASSED",
            detail="qnap_to_plex_topology_simulation_only",
            evidence={"impact": impact},
        )

    def _sc5_fibaro(self, now: float) -> ScenarioResult:
        return self._blocked(
            "5",
            "fibaro_correlation",
            "INT-H Smart Home read-only Fibaro adapters not evidence-wired",
        )

    def _sc6_capacity(self, now: float) -> ScenarioResult:
        asset, metric = self._capacity_target or ("", "")
        if asset:
            self.ensure_reconciled(now=now)
            registry = self.twin.registry
            if not (registry.get(asset) or registry.get_by_adapter(asset) or registry.get_by_name(asset)):
                return ScenarioResult(
                    scenario_id="6", name="capacity_prediction",
                    status="UNAVAILABLE", detail="capacity_target_unknown",
                )
        result = self.predictive.capacity_impact_via_twin_graph(asset_id=asset, metric=metric, now=now)
        assert_no_fabricated_twin_forecast(result)
        forecast = result if isinstance(result, Mapping) else result.as_dict()
        status = forecast.get("status")
        memory_bound = getattr(self.predictive, "memory", None) is not None
        evidence_ids = tuple(forecast.get("evidence_ids") or ())
        if status == "DEPENDENCY_BLOCKED":
            return self._blocked(
                "6",
                "capacity_prediction",
                "INT-001 TwinPredictiveAdapter still refuse-closed on candidate",
            )
        # Unavailable / unbound Memory is not INT-001 PASS.
        if (
            not memory_bound
            or status != "available"
            or not evidence_ids
            or forecast.get("invented_data")
        ):
            return ScenarioResult(
                scenario_id="6",
                name="capacity_prediction",
                status="UNAVAILABLE",
                detail=str(
                    forecast.get("reason")
                    or "capacity_forecast_unavailable"
                ),
                evidence={
                    "forecast": forecast,
                    "memory_bound": memory_bound,
                },
            )
        return ScenarioResult(
            scenario_id="6",
            name="capacity_prediction",
            status="PASSED",
            detail="capacity_forecast_evidence_based",
            evidence={"forecast": forecast, "memory_bound": True},
        )

    def _sc7_failed_remediation(self, now: float) -> ScenarioResult:
        return self._blocked(
            "7",
            "failed_remediation_rollback",
            "INT-003 Self-healing sandbox lifecycle not evidence-wired",
        )

    def _sc8_sandbox_memory(self, now: float) -> ScenarioResult:
        return self._blocked(
            "8",
            "successful_sandbox_memory",
            "INT-003 verified outcome memory path not evidence-wired",
        )

    def _sc9_backup_restore(self, now: float) -> ScenarioResult:
        return self._blocked(
            "9",
            "backup_corruption_restore_rehearsal",
            "INT-005 durable DR restore rehearsal not evidence-wired",
        )

    def _sc10_ai_fallback(self, now: float) -> ScenarioResult:
        return self._blocked(
            "10",
            "ai_provider_fallback",
            "INT-G Hybrid AI fallback evidence path not wired for combined E2E",
        )

    def _sc11_estop(self, now: float) -> ScenarioResult:
        blocked = emergency_stop_blocks_mutations(test_stop_probe=lambda: True)
        if not blocked:
            return ScenarioResult(
                scenario_id="11",
                name="estop_pending_recovery",
                status="FAILED",
                detail="estop_did_not_block_mutations",
            )
        clear = emergency_stop_blocks_mutations(test_stop_probe=lambda: False)
        return ScenarioResult(
            scenario_id="11",
            name="estop_pending_recovery",
            status="PASSED" if clear is False else "FAILED",
            detail="estop_blocks_mutations_then_clears",
            evidence={"blocked_when_active": blocked, "blocked_when_clear": clear},
        )

    def _sc12_crash_recovery(self, now: float) -> ScenarioResult:
        result = self.sandbox.run_pipeline(anomaly_count=5, subject_prefix="e2e12")
        ok = (
            result.get("ok") is True
            and result.get("physical_writes") is False
            and result.get("execution_authorization") is False
            and int(result.get("injected") or 0) >= 5
        )
        return ScenarioResult(
            scenario_id="12",
            name="process_crash_durable_recovery",
            status="PASSED" if ok else "FAILED",
            detail="eda_sandbox_pipeline_on_sqlite_event_bus",
            evidence={
                "injected": result.get("injected"),
                "incidents": result.get("incidents"),
                "recoveries": result.get("recoveries"),
                "bus": self._bus_name,
            },
        )

    def _sc13_unauthorized_api(self, now: float) -> ScenarioResult:
        self.ensure_reconciled(now=now)
        status, body = self._twin_http_dispatch(
            "/api/digital-twin/graph",
            authorized=False,
            platform_factory=lambda: self.twin,
        )
        mut_status, mut_body = self._twin_http_dispatch(
            "/api/digital-twin/blast-radius",
            method="POST",
            body={"target": "mikrotik_crs328", "scope": "connectivity"},
            authorized=False,
            platform_factory=lambda: self.twin,
        )
        ok = (
            status == 403
            and mut_status == 403
            and body.get("physical_writes") is False
            and mut_body.get("physical_writes") is False
        )
        return ScenarioResult(
            scenario_id="13",
            name="unauthorized_api_isolation",
            status="PASSED" if ok else "FAILED",
            detail="unauthorized_twin_reads_and_posts_return_403",
            evidence={
                "graph_status": status,
                "blast_status": mut_status,
                "graph_body": body,
                "blast_body": mut_body,
            },
        )

    def _sc14_ui_evidence(self, now: float) -> ScenarioResult:
        return self._blocked(
            "14",
            "ui_integrated_incident_evidence",
            "INT-I Premium UX on live integrated incident evidence not wired",
        )


def scenario_catalog() -> Sequence[Mapping[str, str]]:
    return SCENARIO_CATALOG
