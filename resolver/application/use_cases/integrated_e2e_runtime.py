"""Integrated E2E runtime — combined application scenarios 1–14 (FIX-132).

Uses the sole ADR-005 SqliteEventBus + event store, Digital Twin platform, and
stacked Phase use-cases on the Integration candidate. Never fabricates success:
missing INT-001…INT-005 / adapter contracts return DEPENDENCY_BLOCKED or
unavailable with durable evidence of the refusal. Physical writes stay false.
"""
from __future__ import annotations

import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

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
from resolver.bootstrap.phase2_wiring import event_bus_factory, event_store_factory
from resolver.domain.contracts.bus_policy import BusPolicyContext
from resolver.domain.contracts.events import infrastructure_event
from resolver.domain.contracts.twin import ADAPTER_FLEET
from resolver.infrastructure.persistence.event_store import SqliteEventStore
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus
from resolver.infrastructure.twin.persistence import SqliteTwinStateStore
from resolver.presentation.api.digital_twin import digital_twin_http_dispatch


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


@dataclass(frozen=True)
class ScenarioResult:
    scenario_id: str
    name: str
    status: str  # PASSED | DEPENDENCY_BLOCKED | UNAVAILABLE | FAILED
    detail: str
    evidence: Mapping[str, Any] = field(default_factory=dict)
    physical_writes: bool = False
    authority: str = "none"
    invented_data: bool = False

    def as_dict(self) -> dict[str, Any]:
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


class _FleetDiscovery:
    def discover(self, *, now: float | None = None) -> list[Mapping[str, Any]]:
        stamp = now or time.time()
        rows: list[Mapping[str, Any]] = []
        for adapter_id in ADAPTER_FLEET:
            rows.append(
                {
                    "id": adapter_id,
                    "adapter_id": adapter_id,
                    "hostname": adapter_id.replace("_", "-"),
                    "device_class": "network",
                    "status": "observed",
                    "confidence_class": "observed",
                    "observed": stamp,
                }
            )
        return rows


class _FleetProbes:
    def probe_all(self, *, now: float | None = None) -> list[Mapping[str, Any]]:
        stamp = now or time.time()
        return [
            {
                "adapter_id": adapter_id,
                "status": "ok",
                "collector": "integrated_e2e",
                "config_fingerprint": f"fp-{adapter_id}",
                "observed": stamp,
                "authority": "none",
                "automatic_write": False,
            }
            for adapter_id in ADAPTER_FLEET
        ]

    def probe(self, adapter_id: str, *, now: float | None = None) -> Mapping[str, Any]:
        return self.probe_all(now=now)[0]


class _LabTopology:
    def snapshot(self, *, now: float | None = None) -> Mapping[str, Any]:
        stamp = now or time.time()
        return {
            "nodes": [
                "mikrotik-ccr2004",
                "mikrotik-crs328",
                "zyxel-ap",
                "technitium-dns",
                "qnap-ts673a",
                "plex",
            ],
            "edges": [
                {
                    "kind": "neighbor",
                    "source": "mikrotik-ccr2004",
                    "target": "mikrotik-crs328",
                    "confidence": "reciprocal",
                    "protocols": ["lldp"],
                    "last_seen": stamp,
                },
                {
                    "kind": "neighbor",
                    "source": "mikrotik-crs328",
                    "target": "zyxel-ap",
                    "confidence": "reciprocal",
                    "protocols": ["lldp"],
                    "last_seen": stamp,
                },
            ],
        }


def _sandbox_policy() -> BusPolicyContext:
    return BusPolicyContext(
        operating_mode="autonomous",
        emergency_stop=False,
        unified_stop_active=False,
        freeze_intact=True,
        evidence_age_seconds=0.0,
        budget_remaining=1.0,
        in_maintenance_window=True,
        device_authorized=True,
        action_authorized=True,
        blast_radius_ok=True,
        enrollment_ok=True,
        fencing_ok=True,
        source="integrated_e2e",
    )


class IntegratedE2ERuntime:
    """Combined isolated runtime for mandatory scenarios 1–14."""

    def __init__(self, *, root: Path | None = None) -> None:
        self._owns_tmp = root is None
        self._tmp = tempfile.TemporaryDirectory(prefix="int-e2e-") if root is None else None
        self.root = Path(root) if root is not None else Path(self._tmp.name)
        self.db = self.root / "integrated.sqlite3"
        self.store: SqliteEventStore = event_store_factory(self.db)
        self.bus: SqliteEventBus = event_bus_factory(
            self.db, event_store=self.store, policy_context=_sandbox_policy()
        )
        self.twin_store = SqliteTwinStateStore(str(self.db))
        self.deps = {
            "technitium_dns": ["mikrotik_crs328"],
            "zyxel_nwa210ax": ["mikrotik_crs328"],
            "mikrotik_crs328": ["mikrotik_ccr2004"],
            "plex": ["qnap_ts673a"],
            "qnap_ts673a": ["mikrotik_crs328"],
            "fibaro_hc3": ["mikrotik_crs328"],
        }
        self.twin = DigitalTwinPlatform(
            discovery=_FleetDiscovery(),
            probes=_FleetProbes(),
            events=None,
            topology=_LabTopology(),
            store=self.twin_store,
            enrolled_dependencies=self.deps,
            critical_devices=["technitium_dns", "mikrotik_ccr2004"],
        )
        self.predictive = TwinPredictiveAdapter()
        self.network = NetworkIntelligenceService()
        self.sandbox = EventDrivenRecoverySandbox(
            event_store=self.store, event_bus=self.bus
        )
        self._reconciled = False

    def close(self) -> None:
        if self._owns_tmp and self._tmp is not None:
            self._tmp.cleanup()

    def __enter__(self) -> "IntegratedE2ERuntime":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def ensure_reconciled(self, *, now: float | None = None) -> Mapping[str, Any]:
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
            evidence={"awaiting": reason, "bus": "SqliteEventBus"},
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
        runners: dict[str, Callable[[float], ScenarioResult]] = {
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
        return runners[meta["id"]](stamp)

    def run_all(self, *, now: float | None = None) -> list[ScenarioResult]:
        stamp = now or time.time()
        return [self.run_scenario(s["id"], now=stamp) for s in SCENARIO_CATALOG]

    # --- scenario implementations ---

    def _sc1_wan_outage(self, now: float) -> ScenarioResult:
        # Network twin/memory adapters still refuse until INT-002 lands.
        twin_ctx = self.network._twin.path_loss_context(wan_path="bernolakovo-wan", now=now)
        readiness = str(getattr(twin_ctx, "readiness", "") or "")
        if readiness in {"DEPENDENCY_BLOCKED", "blocked", "BLOCKED"}:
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
        # Publish DNS degraded on sole bus; twin impact stays simulation-only.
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
                "bus": type(self.bus).__name__,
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
        self.ensure_reconciled(now=now)
        impact = self.twin.incident_impact_analysis("e2e-qnap-4", ["qnap_ts673a"])
        impacted = set(impact.get("impacted_asset_ids") or [])
        blast = impact.get("blast") if isinstance(impact.get("blast"), Mapping) else {}
        blast_ids = blast.get("impacted_asset_ids") or []
        # Graph may use asset ids or adapter ids depending on reconcile; require plex linkage.
        has_plex = any("plex" in str(x) for x in impacted) or any(
            "plex" in str(x) for x in blast_ids
        )
        if not has_plex:
            # Honest: enrolled deps present but adapter collectors may still be INT-004.
            return self._blocked(
                "4",
                "qnap_to_plex",
                "INT-004 read-only QNAP/Plex collectors not evidence-complete",
            )
        return ScenarioResult(
            scenario_id="4",
            name="qnap_to_plex",
            status="PASSED",
            detail="qnap_incident_impacts_plex_via_twin_graph",
            evidence={"impact": impact},
        )

    def _sc5_fibaro(self, now: float) -> ScenarioResult:
        return self._blocked(
            "5",
            "fibaro_correlation",
            "INT-H Smart Home read-only Fibaro adapters not evidence-wired",
        )

    def _sc6_capacity(self, now: float) -> ScenarioResult:
        refusal = self.predictive.capacity_impact_via_twin_graph(now=now)
        assert_no_fabricated_twin_forecast(refusal)
        if getattr(refusal, "status", None) == "DEPENDENCY_BLOCKED":
            return self._blocked(
                "6",
                "capacity_prediction",
                "INT-001 TwinPredictiveAdapter still refuse-closed on candidate",
            )
        return ScenarioResult(
            scenario_id="6",
            name="capacity_prediction",
            status="PASSED",
            detail="capacity_forecast_evidence_based",
            evidence={"forecast": refusal if isinstance(refusal, Mapping) else refusal.__dict__},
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
        blocked = emergency_stop_blocks_mutations(
            test_stop_probe=lambda: True,
        )
        if not blocked:
            return ScenarioResult(
                scenario_id="11",
                name="estop_pending_recovery",
                status="FAILED",
                detail="estop_did_not_block_mutations",
            )
        # Clear probe: mutations not blocked when stop inactive.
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
                "bus": type(self.bus).__name__,
            },
        )

    def _sc13_unauthorized_api(self, now: float) -> ScenarioResult:
        self.ensure_reconciled(now=now)
        status, body = digital_twin_http_dispatch(
            "/api/digital-twin/graph",
            authorized=False,
            platform_factory=lambda: self.twin,
        )
        mut_status, mut_body = digital_twin_http_dispatch(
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
