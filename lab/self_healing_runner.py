#!/usr/bin/env python3
"""Run JARVIS self-healing against the isolated compose lab.

The lab runner injects failures and independently observes outcomes.
JARVIS performs detection, diagnosis, policy, sandbox remediation, and
verification. Lab runner command success is never recovery.
Infrastructure LAB_PASS stays separate from integration results.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lab.verification import ComposeRecoveryVerifier  # noqa: E402
from lab.honesty import recovery_verified  # noqa: E402
from lab.runner import (  # noqa: E402
    SCENARIO_IDS,
    compose,
    docker_available,
    http_healthy,
    inspect_running,
    observe,
    restore_baseline,
    wait_for,
    wait_stack,
    _set_loss_ratio,
    _toxiproxy_latency,
)
from resolver.application.adapters.self_healing import (  # noqa: E402
    StaticHealAdapterRegistry,
    UnavailableTwinScenarioPort,
)
from resolver.application.adapters.self_healing_eda import EventStoreHealOutbox  # noqa: E402
from resolver.application.adapters.self_healing_lab_cascade import (  # noqa: E402
    LabCascadePrecheckAdapter,
)
from resolver.application.use_cases.self_healing_lab_pipeline import (  # noqa: E402
    SelfHealLabPipeline,
)
from resolver.application.use_cases.self_healing_policy import SelfHealPolicyGate  # noqa: E402
from resolver.application.use_cases.self_healing_sandbox_lifecycle import (  # noqa: E402
    SelfHealSandboxLifecycle,
)
from resolver.domain.contracts.bus_policy import BusPolicyContext  # noqa: E402
from resolver.infrastructure.adapters.self_healing_lab import (  # noqa: E402
    PROBES_BY_SUBJECT,
    LabComposeControl,
    LabHealRemediator,
    LabIndependentObserver,
    LabLiveHealProbeCollector,
    LabMonitor,
)
from resolver.infrastructure.adapters.self_healing_memory import (  # noqa: E402
    SqliteHealOutcomeMemoryPort,
)
from resolver.infrastructure.persistence.event_store import SqliteEventStore  # noqa: E402
from resolver.infrastructure.persistence.self_heal_lab_memory import (  # noqa: E402
    SqliteHealBudgetPort,
    SqliteHealLabIncidentMemory,
)
from resolver.infrastructure.persistence.self_heal_sandbox_store import (  # noqa: E402
    SqliteSelfHealSandboxStore,
)
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus  # noqa: E402

INTEGRATION_PASS = "INTEGRATION_PASS"
INTEGRATION_FAIL = "INTEGRATION_FAIL"
NOT_EXECUTED = "NOT_EXECUTED"
UNAVAILABLE = "UNAVAILABLE"
ACCEPTANCE_SCOPE = "self_healing_lab_integration"
PRODUCTION_GO = False

CORE_SCENARIOS = SCENARIO_IDS
EXTRA_SCENARIOS = (
    "concurrent_incidents",
    "duplicate_event_delivery",
    "restart_during_remediation",
    "unsuccessful_rollback",
    "recovery_then_immediate_recurrence",
    "missing_monitoring_evidence",
    "conflicting_recovery_observations",
    "remediation_loop_prevention",
    "exhausted_retry_budget",
    "emergency_stop_during_execution",
)
ALL_SCENARIOS = CORE_SCENARIOS + EXTRA_SCENARIOS

SUBJECT_BY_SCENARIO = {
    "service_unavailable": "http-b",
    "container_crash": "http-a",
    "dns_failure": "dns",
    "network_latency": "toxiproxy",
    "packet_loss": "loss-proxy",
    "dependency_outage": "http-dep",
    "monitoring_outage": "prometheus",
    "failed_remediation": "http-b",
    "recovery_verification": "http-b",
    "repeated_incident_detection": "http-b",
    "recovery_then_immediate_recurrence": "http-b",
    "duplicate_event_delivery": "http-b",
    "restart_during_remediation": "http-b",
    "unsuccessful_rollback": "http-b",
    "missing_monitoring_evidence": "http-b",
    "conflicting_recovery_observations": "http-b",
    "remediation_loop_prevention": "http-b",
    "exhausted_retry_budget": "http-b",
    "emergency_stop_during_execution": "http-b",
}


def _policy_ctx() -> BusPolicyContext:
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
        source="self_healing_lab_integration",
    )


class Runtime:
    def __init__(self, db: Path, *, remediator_mode: str = "recover", fail_restore: bool = False,
                 budget_per_hour: int = 8, cooldown_seconds: float = 0.0,
                 stop_check: Callable[[], bool] | None = None):
        self.db = db
        self.control = LabComposeControl()
        self.monitor = LabMonitor(self.control)
        self.collector = LabLiveHealProbeCollector(self.control, self.monitor)
        self.observer = LabIndependentObserver(self.collector)
        self.remediator = LabHealRemediator(
            self.control, mode=remediator_mode, fail_restore=fail_restore
        )
        self.store = SqliteSelfHealSandboxStore(db)
        self.event_store = SqliteEventStore(db)
        self.bus = SqliteEventBus(
            db,
            event_store=self.event_store,
            max_attempts=5,
            policy_context=_policy_ctx(),
        )
        self.outbox = EventStoreHealOutbox(event_store=self.event_store, event_bus=self.bus)
        self.outcome_memory = SqliteHealOutcomeMemoryPort(db)
        self.incidents = SqliteHealLabIncidentMemory(db)
        self.budgets = SqliteHealBudgetPort(
            db, budget_per_hour=budget_per_hour, cooldown_seconds=cooldown_seconds
        )
        verification = ComposeRecoveryVerifier()
        self.lifecycle = SelfHealSandboxLifecycle(
            store=self.store,
            policy=SelfHealPolicyGate(
                adapters=StaticHealAdapterRegistry(),
                budgets=self.budgets,
            ),
            cascade=LabCascadePrecheckAdapter(),
            twin=UnavailableTwinScenarioPort(),
            memory=self.outcome_memory,
            verification=verification,
            independent_observer=self.observer,
            outbox=self.outbox,
            event_store=self.event_store,
            disposable_remediator=self.remediator,
            stop_check=stop_check,
        )
        self.pipeline = SelfHealLabPipeline(
            lifecycle=self.lifecycle,
            monitor=self.monitor,
            incident_memory=self.incidents,
            event_store=self.event_store,
            event_bus=self.bus,
            budgets=self.budgets,
            stop_check=stop_check,
        )


def independent_observe(subject: str) -> dict[str, Any]:
    if subject in {"http-a", "http-b", "http-dep"}:
        return http_healthy(subject)
    if subject == "dns":
        return observe("dns", "--server", "dns", "--name", "app.lab.infraops.local")
    if subject == "prometheus":
        return observe("prometheus-ready", "--url", "http://prometheus:9090")
    if subject == "toxiproxy":
        return observe("rtt", "--url", "http://toxiproxy:18080/observe", "--samples", "5")
    if subject == "loss-proxy":
        return observe("packet", "--url", "http://loss-proxy:18082/observe", "--samples", "8")
    if subject == "redis":
        return observe("redis", "--host", "redis")
    return {
        "source": "http_observe",
        "observed_by": "independent_observer",
        "healthy": False,
        "used_remediator_exit_code": False,
        "error": "unknown_subject",
    }


def independent_recovered(subject: str, observation: dict[str, Any] | None) -> bool:
    if observation is None:
        return False
    if not recovery_verified(observation):
        return False
    if subject == "toxiproxy":
        median = float(observation.get("median_rtt_ms") or 0.0)
        return median < 300.0
    return True


def inject(scenario: str) -> dict[str, Any]:
    injected_at = time.monotonic()
    if scenario in {"service_unavailable", "failed_remediation", "recovery_verification",
                    "repeated_incident_detection", "duplicate_event_delivery",
                    "restart_during_remediation", "unsuccessful_rollback",
                    "recovery_then_immediate_recurrence", "missing_monitoring_evidence",
                    "conflicting_recovery_observations", "remediation_loop_prevention",
                    "exhausted_retry_budget", "emergency_stop_during_execution"}:
        compose("stop", "http-b")
        wait_for(lambda: http_healthy("http-b").get("healthy") is not True, timeout=15)
    elif scenario == "container_crash":
        compose("kill", "http-a")
        wait_for(lambda: inspect_running("http-a").get("running") is False, timeout=15)
    elif scenario == "dns_failure":
        compose("stop", "dns")
        wait_for(
            lambda: observe("dns", "--server", "dns", "--name", "app.lab.infraops.local").get("healthy")
            is not True,
            timeout=15,
        )
    elif scenario == "network_latency":
        _toxiproxy_latency(True)
        time.sleep(0.4)
    elif scenario == "packet_loss":
        _set_loss_ratio(0.5)
        time.sleep(0.4)
    elif scenario == "dependency_outage":
        compose("stop", "redis")
        wait_for(lambda: http_healthy("http-dep").get("healthy") is not True, timeout=15)
    elif scenario == "monitoring_outage":
        compose("stop", "prometheus")
        wait_for(
            lambda: observe("prometheus-ready", "--url", "http://prometheus:9090").get("healthy")
            is not True,
            timeout=15,
        )
    elif scenario == "concurrent_incidents":
        compose("stop", "http-a")
        compose("stop", "http-b")
        wait_for(lambda: http_healthy("http-a").get("healthy") is not True, timeout=15)
        wait_for(lambda: http_healthy("http-b").get("healthy") is not True, timeout=15)
    return {"injected_at": injected_at, "scenario": scenario}


def wait_snapshot_unhealthy(runtime: Runtime, subject: str, timeout: float = 20.0) -> dict[str, Any]:
    snap: dict[str, Any] = {}

    def _down() -> bool:
        nonlocal snap
        snap = runtime.pipeline.observe(subject)
        return snap.get("healthy") is not True

    wait_for(_down, timeout=timeout)
    return snap


def wait_independent(subject: str, timeout: float = 25.0) -> dict[str, Any] | None:
    obs: dict[str, Any] | None = None

    def _up() -> bool:
        nonlocal obs
        obs = independent_observe(subject)
        return independent_recovered(subject, obs)

    wait_for(_up, timeout=timeout)
    return obs


def metrics_template() -> dict[str, Any]:
    return {
        "detection_time_ms": None,
        "diagnosis_time_ms": None,
        "recovery_time_ms": None,
        "total_incident_duration_ms": None,
        "remediation_attempts": 0,
        "false_positive_recovery_count": 0,
        "duplicate_side_effects": 0,
        "successful_rollback_count": 0,
    }


def row(
    scenario_id: str,
    *,
    passed: bool,
    jarvis: dict[str, Any] | None,
    independent: dict[str, Any] | None,
    metrics: dict[str, Any],
    extra: dict[str, Any] | None = None,
    expect_recovery: bool = True,
) -> dict[str, Any]:
    payload = {
        "id": scenario_id,
        "result": INTEGRATION_PASS if passed else INTEGRATION_FAIL,
        "executed": True,
        "acceptance_scope": ACCEPTANCE_SCOPE,
        "production_go": PRODUCTION_GO,
        "production_pass": False,
        "release_pass": False,
        "lab_pass_separate": True,
        "jarvis": jarvis or {},
        "independent_observation": independent,
        "recovery_based_on_command_success": False,
        "expect_recovery": expect_recovery,
        "metrics": metrics,
        "twin_status": "DEPENDENCY_BLOCKED",
        "phase4_memory": "DEPENDENCY_BLOCKED",
        "physical_writes": False,
    }
    if extra:
        payload.update(extra)
    return payload


def _fill_metrics(metrics: dict[str, Any], jarvis: dict[str, Any], remediator: LabHealRemediator,
                  *, recovered_ms: float | None, injected_at: float, ended: float) -> None:
    timings = jarvis.get("timings_ms") or {}
    metrics["detection_time_ms"] = timings.get("detection")
    metrics["diagnosis_time_ms"] = timings.get("diagnosis")
    metrics["recovery_time_ms"] = recovered_ms if recovered_ms is not None else timings.get("recovery")
    metrics["total_incident_duration_ms"] = round((ended - injected_at) * 1000, 3)
    metrics["remediation_attempts"] = remediator.attempts
    if jarvis.get("rolled_back"):
        metrics["successful_rollback_count"] = 1 if jarvis.get("rolled_back") else 0


def run_core(runtime: Runtime, scenario: str, *, remediator_mode: str = "recover") -> dict[str, Any]:
    subject = SUBJECT_BY_SCENARIO[scenario]
    injected = inject(scenario)
    snap = wait_snapshot_unhealthy(runtime, subject)
    detected_unhealthy = snap.get("healthy") is not True
    t0 = time.monotonic()
    jarvis = runtime.pipeline.handle_snapshot(
        snap,
        scenario=scenario,
        expected_probes=PROBES_BY_SUBJECT[subject],
    )
    independent = None
    recovered = False
    if remediator_mode == "recover" and scenario not in {"failed_remediation"}:
        independent = wait_independent(subject, timeout=25)
        recovered = independent_recovered(subject, independent)
    else:
        independent = independent_observe(subject)
        recovered = independent_recovered(subject, independent)
    ended = time.monotonic()
    recovered_ms = round((ended - t0) * 1000, 3) if recovered else None
    metrics = metrics_template()
    _fill_metrics(
        metrics,
        jarvis,
        runtime.remediator,
        recovered_ms=recovered_ms,
        injected_at=injected["injected_at"],
        ended=ended,
    )
    false_positive = bool(jarvis.get("verified")) and not recovered
    metrics["false_positive_recovery_count"] = 1 if false_positive else 0
    command_ok = any(item.get("command_ok") for item in runtime.remediator.history)
    if scenario == "failed_remediation":
        passed = (
            detected_unhealthy
            and jarvis.get("detected") is True
            and jarvis.get("verified") is not True
            and recovered is False
            and independent.get("healthy") is not True
            and command_ok
            and jarvis.get("command_ok_is_not_recovery") is True
        )
        expect_recovery = False
    elif scenario == "recovery_verification":
        passed = (
            detected_unhealthy
            and jarvis.get("verified") is True
            and recovered
            and recovery_verified(independent)
            and false_positive is False
        )
        expect_recovery = True
    else:
        passed = (
            detected_unhealthy
            and jarvis.get("detected") is True
            and jarvis.get("verified") is True
            and recovered
            and false_positive is False
            and jarvis.get("lifecycle", {}).get("physical_writes") is False
        )
        expect_recovery = True
    return row(
        scenario,
        passed=passed,
        jarvis=jarvis,
        independent=independent,
        metrics=metrics,
        expect_recovery=expect_recovery,
        extra={
            "detection_snapshot": {"status": snap.get("status"), "healthy": snap.get("healthy")},
            "remediator_command_ok": command_ok,
            "lifecycle_stages": (jarvis.get("lifecycle") or {}).get("stages"),
        },
    )


def run_repeated(runtime: Runtime) -> dict[str, Any]:
    first = run_core(runtime, "repeated_incident_detection")
    restore_baseline()
    runtime.remediator.attempts = 0
    second = run_core(runtime, "repeated_incident_detection")
    incidents = runtime.incidents.prior_resolved("repeated_incident_detection:http-b")
    recurrence = any(item.get("recurrence_count", 1) >= 2 for item in incidents) or (
        (second.get("jarvis") or {}).get("incident") or {}
    ).get("recurrence") is True
    passed = (
        first.get("result") == INTEGRATION_PASS
        and second.get("result") == INTEGRATION_PASS
        and recurrence
    )
    metrics = metrics_template()
    metrics["remediation_attempts"] = (
        (first.get("metrics") or {}).get("remediation_attempts", 0)
        + (second.get("metrics") or {}).get("remediation_attempts", 0)
    )
    metrics["detection_time_ms"] = (second.get("metrics") or {}).get("detection_time_ms")
    metrics["diagnosis_time_ms"] = (second.get("metrics") or {}).get("diagnosis_time_ms")
    metrics["recovery_time_ms"] = (second.get("metrics") or {}).get("recovery_time_ms")
    metrics["total_incident_duration_ms"] = (second.get("metrics") or {}).get("total_incident_duration_ms")
    return row(
        "repeated_incident_detection",
        passed=passed,
        jarvis={"first": first.get("jarvis"), "second": second.get("jarvis")},
        independent=second.get("independent_observation"),
        metrics=metrics,
        extra={"recurrence_detected": recurrence, "prior_incidents": list(incidents)},
    )


def run_concurrent(db: Path) -> dict[str, Any]:
    inject("concurrent_incidents")
    injected_at = time.monotonic()

    def _one(subject: str) -> dict[str, Any]:
        runtime = Runtime(db)
        snap = wait_snapshot_unhealthy(runtime, subject)
        return runtime.pipeline.handle_snapshot(
            snap,
            scenario="concurrent_incidents",
            expected_probes=PROBES_BY_SUBJECT[subject],
            idempotency_key=f"concurrent:{subject}:{time.time_ns()}",
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        fut_a = pool.submit(_one, "http-a")
        fut_b = pool.submit(_one, "http-b")
        jarvis_a = fut_a.result()
        jarvis_b = fut_b.result()
    obs_a = wait_independent("http-a")
    obs_b = wait_independent("http-b")
    recovered = independent_recovered("http-a", obs_a) and independent_recovered("http-b", obs_b)
    passed = (
        jarvis_a.get("verified") is True
        and jarvis_b.get("verified") is True
        and recovered
    )
    metrics = metrics_template()
    metrics["total_incident_duration_ms"] = round((time.monotonic() - injected_at) * 1000, 3)
    metrics["remediation_attempts"] = 2
    metrics["detection_time_ms"] = (jarvis_a.get("timings_ms") or {}).get("detection")
    metrics["diagnosis_time_ms"] = (jarvis_a.get("timings_ms") or {}).get("diagnosis")
    metrics["recovery_time_ms"] = metrics["total_incident_duration_ms"]
    return row(
        "concurrent_incidents",
        passed=passed,
        jarvis={"http-a": jarvis_a, "http-b": jarvis_b},
        independent={"http-a": obs_a, "http-b": obs_b},
        metrics=metrics,
    )


def run_duplicate(runtime: Runtime) -> dict[str, Any]:
    injected = inject("duplicate_event_delivery")
    snap = wait_snapshot_unhealthy(runtime, "http-b")
    key = "dup-event-http-b"
    first = runtime.pipeline.handle_snapshot(
        snap,
        scenario="duplicate_event_delivery",
        expected_probes=PROBES_BY_SUBJECT["http-b"],
        idempotency_key=key,
    )
    attempts_after_first = runtime.remediator.attempts
    second = runtime.pipeline.handle_snapshot(
        snap,
        scenario="duplicate_event_delivery",
        expected_probes=PROBES_BY_SUBJECT["http-b"],
        idempotency_key=key,
    )
    independent = wait_independent("http-b")
    recovered = independent_recovered("http-b", independent)
    duplicate_side_effects = max(0, runtime.remediator.attempts - attempts_after_first)
    passed = (
        first.get("verified") is True
        and second.get("duplicate") is True
        and duplicate_side_effects == 0
        and recovered
    )
    metrics = metrics_template()
    _fill_metrics(
        metrics,
        first,
        runtime.remediator,
        recovered_ms=(first.get("timings_ms") or {}).get("recovery"),
        injected_at=injected["injected_at"],
        ended=time.monotonic(),
    )
    metrics["duplicate_side_effects"] = duplicate_side_effects
    return row(
        "duplicate_event_delivery",
        passed=passed,
        jarvis={"first": first, "second": second},
        independent=independent,
        metrics=metrics,
    )


def run_restart(runtime: Runtime) -> dict[str, Any]:
    injected = inject("restart_during_remediation")
    snap = wait_snapshot_unhealthy(runtime, "http-b")
    run_id = "hsand_restart_probe"
    worker_id = "lab-restart-worker"
    lease = runtime.store.begin_run(
        run_id=run_id, subject="http-b", correlation_id="restart", worker_id=worker_id
    )
    runtime.store.save_sandbox_state(
        run_id=run_id,
        worker_id=worker_id,
        fencing_token=int(lease["fencing_token"]),
        phase="applied",
        state={"applied": True, "health": "sandbox_applied", "subject": "http-b"},
    )
    runtime.store.expire_lease(run_id, lease_until=0.0, updated_at=time.time() - 120)
    restarted = Runtime(runtime.db)
    reconcile = restarted.store.reconcile_orphaned_runs(stale_after_seconds=30.0)
    quarantined = any(item.get("run_id") == run_id for item in (reconcile.get("runs") or []))
    jarvis = restarted.pipeline.handle_snapshot(
        snap,
        scenario="restart_during_remediation",
        expected_probes=PROBES_BY_SUBJECT["http-b"],
    )
    independent = wait_independent("http-b")
    recovered = independent_recovered("http-b", independent)
    passed = quarantined and jarvis.get("verified") is True and recovered
    metrics = metrics_template()
    _fill_metrics(
        metrics,
        jarvis,
        restarted.remediator,
        recovered_ms=(jarvis.get("timings_ms") or {}).get("recovery"),
        injected_at=injected["injected_at"],
        ended=time.monotonic(),
    )
    if quarantined:
        metrics["successful_rollback_count"] = 1
    return row(
        "restart_during_remediation",
        passed=passed,
        jarvis=jarvis,
        independent=independent,
        metrics=metrics,
        extra={"reconcile": dict(reconcile), "quarantined": quarantined},
    )


def run_unsuccessful_rollback(db: Path) -> dict[str, Any]:
    runtime = Runtime(db, remediator_mode="noop", fail_restore=True)
    injected = inject("unsuccessful_rollback")
    snap = wait_snapshot_unhealthy(runtime, "http-b")
    jarvis = runtime.pipeline.handle_snapshot(
        snap,
        scenario="unsuccessful_rollback",
        expected_probes=PROBES_BY_SUBJECT["http-b"],
    )
    independent = independent_observe("http-b")
    still_down = independent.get("healthy") is not True
    # Restore bookkeeping may succeed even when remediator restore fails; the
    # independent observation must remain unhealthy and recovery must not be claimed.
    stages = ((jarvis.get("lifecycle") or {}).get("stages") or [])
    passed = (
        jarvis.get("verified") is not True
        and "sandbox_execution" in stages
        and "rollback" in stages
        and runtime.remediator.attempts == 1
        and still_down
        and recovery_verified(independent) is False
        and (jarvis.get("lifecycle") or {}).get("halt_reason") != "budget_exhausted"
    )
    metrics = metrics_template()
    _fill_metrics(
        metrics,
        jarvis,
        runtime.remediator,
        recovered_ms=None,
        injected_at=injected["injected_at"],
        ended=time.monotonic(),
    )
    metrics["successful_rollback_count"] = 0
    return row(
        "unsuccessful_rollback",
        passed=passed,
        jarvis=jarvis,
        independent=independent,
        metrics=metrics,
        expect_recovery=False,
        extra={"rollback_command_failed": True},
    )


def run_immediate_recurrence(runtime: Runtime) -> dict[str, Any]:
    first = run_core(runtime, "recovery_then_immediate_recurrence")
    inject("recovery_then_immediate_recurrence")
    snap = wait_snapshot_unhealthy(runtime, "http-b")
    second = runtime.pipeline.handle_snapshot(
        snap,
        scenario="recovery_then_immediate_recurrence",
        expected_probes=PROBES_BY_SUBJECT["http-b"],
        idempotency_key=f"recurrence:{time.time_ns()}",
    )
    independent = wait_independent("http-b")
    recovered = independent_recovered("http-b", independent)
    recurrence = ((second.get("incident") or {}).get("recurrence") is True)
    passed = first.get("result") == INTEGRATION_PASS and recurrence and second.get("verified") is True and recovered
    metrics = dict(first.get("metrics") or metrics_template())
    metrics["remediation_attempts"] = runtime.remediator.attempts
    return row(
        "recovery_then_immediate_recurrence",
        passed=passed,
        jarvis={"first": first.get("jarvis"), "second": second},
        independent=independent,
        metrics=metrics,
        extra={"recurrence_detected": recurrence},
    )


def run_missing_evidence(runtime: Runtime) -> dict[str, Any]:
    injected = inject("missing_monitoring_evidence")
    snap = {
        "subject": "http-b",
        "status": "unknown",
        "healthy": False,
        "source": "lab_monitor",
        "symptoms": ("missing_evidence",),
        "evidence": {},
        "missing_evidence": True,
        "fabricated": False,
    }
    jarvis = runtime.pipeline.handle_snapshot(
        snap,
        scenario="missing_monitoring_evidence",
        expected_probes=PROBES_BY_SUBJECT["http-b"],
    )
    independent = independent_observe("http-b")
    passed = (
        jarvis.get("reason") == "missing_monitoring_evidence"
        and jarvis.get("verified") is not True
        and runtime.remediator.attempts == 0
        and independent.get("healthy") is not True
    )
    metrics = metrics_template()
    metrics["total_incident_duration_ms"] = round((time.monotonic() - injected["injected_at"]) * 1000, 3)
    return row(
        "missing_monitoring_evidence",
        passed=passed,
        jarvis=jarvis,
        independent=independent,
        metrics=metrics,
        expect_recovery=False,
    )


def run_conflicting(db: Path) -> dict[str, Any]:
    runtime = Runtime(db)
    injected = inject("conflicting_recovery_observations")
    snap = wait_snapshot_unhealthy(runtime, "http-b")
    jarvis = runtime.pipeline.handle_snapshot(
        snap,
        scenario="conflicting_recovery_observations",
        expected_probes=PROBES_BY_SUBJECT["http-b"],
    )
    http_obs = independent_observe("http-b")
    inspect_obs = inspect_running("http-b")
    recovered = wait_independent("http-b")
    # After remediation, force a real second-source disagreement: stop the
    # container again and compare HTTP vs inspect vs Prometheus scrape.
    compose("stop", "http-b")
    wait_for(lambda: http_healthy("http-b").get("healthy") is not True, timeout=15)
    http_after = independent_observe("http-b")
    inspect_after = inspect_running("http-b")
    prom_after = observe("prometheus", "--url", "http://prometheus:9090", "--expr", 'lab_up{service="http-b"}')
    conflict = (
        (http_after.get("healthy") is True) != (inspect_after.get("running") is True)
        or (http_after.get("healthy") is True) != (prom_after.get("healthy") is True)
        or http_after.get("healthy") is not True
    )
    accepted = recovery_verified(http_after) and inspect_after.get("running") is True
    first_recovered = independent_recovered("http-b", recovered)
    passed = (
        jarvis.get("verified") is True
        and first_recovered
        and conflict
        and accepted is False
        and recovery_verified(http_after) is False
    )
    metrics = metrics_template()
    _fill_metrics(
        metrics,
        jarvis,
        runtime.remediator,
        recovered_ms=(jarvis.get("timings_ms") or {}).get("recovery"),
        injected_at=injected["injected_at"],
        ended=time.monotonic(),
    )
    metrics["false_positive_recovery_count"] = 1 if jarvis.get("verified") and not recovery_verified(http_after) else 0
    return row(
        "conflicting_recovery_observations",
        passed=passed,
        jarvis=jarvis,
        independent={
            "http_after_recovery": recovered,
            "http_conflict": http_after,
            "inspect_conflict": inspect_after,
            "prometheus_conflict": prom_after,
            "pre_conflict_http": http_obs,
            "pre_conflict_inspect": inspect_obs,
        },
        metrics=metrics,
        expect_recovery=False,
        extra={"conflict_detected": conflict, "accepted_recovery": False},
    )


def run_loop_prevention(db: Path) -> dict[str, Any]:
    runtime = Runtime(db, remediator_mode="noop", budget_per_hour=2, cooldown_seconds=0.0)
    injected = inject("remediation_loop_prevention")
    outcomes = []
    for index in range(3):
        snap = wait_snapshot_unhealthy(runtime, "http-b")
        outcomes.append(
            runtime.pipeline.handle_snapshot(
                snap,
                scenario="remediation_loop_prevention",
                expected_probes=PROBES_BY_SUBJECT["http-b"],
                idempotency_key=f"loop:{index}:{time.time_ns()}",
            )
        )
    independent = independent_observe("http-b")
    halted = any(
        (item.get("lifecycle") or {}).get("halt_reason") == "budget_exhausted"
        or item.get("reason") == "budget_exhausted"
        for item in outcomes
    )
    passed = halted and runtime.remediator.attempts <= 2 and independent.get("healthy") is not True
    metrics = metrics_template()
    metrics["remediation_attempts"] = runtime.remediator.attempts
    metrics["total_incident_duration_ms"] = round((time.monotonic() - injected["injected_at"]) * 1000, 3)
    return row(
        "remediation_loop_prevention",
        passed=passed,
        jarvis={"attempts": outcomes},
        independent=independent,
        metrics=metrics,
        expect_recovery=False,
        extra={"budget_halt": halted},
    )


def run_exhausted_budget(db: Path) -> dict[str, Any]:
    runtime = Runtime(db, budget_per_hour=1, cooldown_seconds=0.0)
    runtime.budgets.record_attempt("http-b")
    injected = inject("exhausted_retry_budget")
    snap = wait_snapshot_unhealthy(runtime, "http-b")
    jarvis = runtime.pipeline.handle_snapshot(
        snap,
        scenario="exhausted_retry_budget",
        expected_probes=PROBES_BY_SUBJECT["http-b"],
    )
    independent = independent_observe("http-b")
    halt = (jarvis.get("lifecycle") or {}).get("halt_reason") or jarvis.get("reason")
    passed = (
        halt == "budget_exhausted"
        and jarvis.get("verified") is not True
        and runtime.remediator.attempts == 0
        and independent.get("healthy") is not True
    )
    metrics = metrics_template()
    metrics["total_incident_duration_ms"] = round((time.monotonic() - injected["injected_at"]) * 1000, 3)
    metrics["remediation_attempts"] = runtime.remediator.attempts
    return row(
        "exhausted_retry_budget",
        passed=passed,
        jarvis=jarvis,
        independent=independent,
        metrics=metrics,
        expect_recovery=False,
    )


def run_estop(db: Path) -> dict[str, Any]:
    state = {"armed": False}

    def stop_check() -> bool:
        return bool(state["armed"])

    runtime = Runtime(db, stop_check=stop_check)
    injected = inject("emergency_stop_during_execution")
    snap = wait_snapshot_unhealthy(runtime, "http-b")
    original = runtime.remediator.remediate

    def wrapped(*, plan_id: str, subject: str):
        result = original(plan_id=plan_id, subject=subject)
        state["armed"] = True
        return result

    runtime.remediator.remediate = wrapped  # type: ignore[method-assign]
    jarvis = runtime.pipeline.handle_snapshot(
        snap,
        scenario="emergency_stop_during_execution",
        expected_probes=PROBES_BY_SUBJECT["http-b"],
    )
    halt = (jarvis.get("lifecycle") or {}).get("halt_reason") or jarvis.get("reason")
    independent = independent_observe("http-b")
    # After remediator start, E-Stop should prevent verified completion.
    passed = (
        halt == "emergency_stop"
        and jarvis.get("verified") is not True
    )
    metrics = metrics_template()
    _fill_metrics(
        metrics,
        jarvis,
        runtime.remediator,
        recovered_ms=None,
        injected_at=injected["injected_at"],
        ended=time.monotonic(),
    )
    if jarvis.get("rolled_back") or (jarvis.get("lifecycle") or {}).get("rolled_back"):
        metrics["successful_rollback_count"] = 1
    return row(
        "emergency_stop_during_execution",
        passed=passed,
        jarvis=jarvis,
        independent=independent,
        metrics=metrics,
        expect_recovery=False,
        extra={"halt_reason": halt},
    )


def blocked_report(reason: str, result: str = NOT_EXECUTED) -> dict[str, Any]:
    return {
        "acceptance_scope": ACCEPTANCE_SCOPE,
        "production_go": False,
        "production_pass": False,
        "release_pass": False,
        "result": result,
        "executed": False,
        "reason": reason,
        "lab_result_separate": True,
        "scenarios": [
            {"id": scenario_id, "result": result, "executed": False, "reason": reason}
            for scenario_id in ALL_SCENARIOS
        ],
    }


def run_all(selected: list[str] | None = None) -> dict[str, Any]:
    available, reason = docker_available()
    if not available:
        return blocked_report(reason, NOT_EXECUTED)
    os.environ["INFRAOPS_OPERATING_MODE"] = os.environ.get("INFRAOPS_OPERATING_MODE") or "1"
    started_here = False
    tmp = tempfile.TemporaryDirectory()
    try:
        wait_stack()
        started_here = True
        rows = []
        for scenario_id in selected or list(ALL_SCENARIOS):
            restore_baseline()
            db = Path(tmp.name) / f"heal-lab-{scenario_id}.db"
            runtime = Runtime(db)
            try:
                if scenario_id == "repeated_incident_detection":
                    item = run_repeated(runtime)
                elif scenario_id == "failed_remediation":
                    runtime = Runtime(db, remediator_mode="noop")
                    item = run_core(runtime, scenario_id, remediator_mode="noop")
                elif scenario_id == "concurrent_incidents":
                    item = run_concurrent(Path(tmp.name) / "heal-lab-concurrent.db")
                elif scenario_id == "duplicate_event_delivery":
                    item = run_duplicate(runtime)
                elif scenario_id == "restart_during_remediation":
                    item = run_restart(runtime)
                elif scenario_id == "unsuccessful_rollback":
                    item = run_unsuccessful_rollback(db)
                elif scenario_id == "recovery_then_immediate_recurrence":
                    item = run_immediate_recurrence(runtime)
                elif scenario_id == "missing_monitoring_evidence":
                    item = run_missing_evidence(runtime)
                elif scenario_id == "conflicting_recovery_observations":
                    item = run_conflicting(db)
                elif scenario_id == "remediation_loop_prevention":
                    item = run_loop_prevention(db)
                elif scenario_id == "exhausted_retry_budget":
                    item = run_exhausted_budget(db)
                elif scenario_id == "emergency_stop_during_execution":
                    item = run_estop(db)
                elif scenario_id in SUBJECT_BY_SCENARIO:
                    item = run_core(runtime, scenario_id)
                else:
                    item = {
                        "id": scenario_id,
                        "result": INTEGRATION_FAIL,
                        "executed": False,
                        "reason": "unknown_scenario",
                    }
            except Exception as exc:
                item = row(
                    scenario_id,
                    passed=False,
                    jarvis={"error": type(exc).__name__, "detail": str(exc)[:400]},
                    independent=None,
                    metrics=metrics_template(),
                    extra={"error": str(exc)[:400]},
                )
            rows.append(item)
        restore_baseline()
        passed = all(item.get("result") == INTEGRATION_PASS for item in rows)
        return {
            "acceptance_scope": ACCEPTANCE_SCOPE,
            "production_go": False,
            "production_pass": False,
            "release_pass": False,
            "result": INTEGRATION_PASS if passed else INTEGRATION_FAIL,
            "executed": True,
            "lab_result_separate": True,
            "scenarios": rows,
        }
    except Exception as exc:
        return blocked_report(str(exc), UNAVAILABLE)
    finally:
        tmp.cleanup()
        if started_here and os.environ.get("INFRAOPS_LAB_KEEP_UP") != "1":
            compose("down", "-v", timeout=60)


def main() -> int:
    parser = argparse.ArgumentParser(description="JARVIS self-healing isolated lab integration")
    parser.add_argument("--evidence", default="")
    parser.add_argument("--scenario", action="append", dest="scenarios")
    parser.add_argument("--keep-up", action="store_true")
    args = parser.parse_args()
    if args.keep_up:
        os.environ["INFRAOPS_LAB_KEEP_UP"] = "1"
    report = run_all(args.scenarios)
    text = json.dumps(report, indent=2, sort_keys=True, default=str)
    print(text)
    if args.evidence:
        Path(args.evidence).write_text(text + "\n", encoding="utf-8")
    if report.get("executed") is not True:
        return 2
    return 0 if report.get("result") == INTEGRATION_PASS else 1


if __name__ == "__main__":
    raise SystemExit(main())
