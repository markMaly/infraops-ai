"""Opt-in isolated scenario execution. No hardware access or release authority."""
from resolver.application.use_cases.integrated_e2e_runtime import (
    IntegratedE2ERuntime, SCENARIO_CATALOG, ScenarioResult,
)
from resolver.application.use_cases.smart_home_observe import Phase9SmartHomeObserve
from resolver.bootstrap.network_wiring import wire_network_intelligence
from resolver.domain.contracts.events import infrastructure_event
from resolver.domain.contracts.hybrid_ai_policy import HybridOptimizationGateInput, evaluate_hybrid_policy
from resolver.infrastructure.adapters.smarthome.in_memory import (
    InMemoryNetworkObserve, InMemorySmartHomeObserve, fibaro_observe_double,
)
from resolver.infrastructure.persistence.memory_store import SqliteMemoryStore
from resolver.rca_engine import rca_assess

from .browser import check_card
from .probes import outage
from .recovery import checked_recovery, persist_recovery
from .restore import application_smoke_available, rehearse


def outcome(number, detail, evidence=None, *, unavailable=False):
    return ScenarioResult(
        scenario_id=str(number), name=SCENARIO_CATALOG[number - 1]["name"],
        status="PASSED" if evidence else ("UNAVAILABLE" if unavailable else "FAILED"),
        detail=detail, evidence=evidence or {},
    )


class IsolatedRuntime(IntegratedE2ERuntime):
    """Reuse the original dispatcher, bus, Twin, Memory and safety checks."""

    lab_report = None
    chromium = None
    verified_incident = None

    def _sc1_wan_outage(self, now):
        self.ensure_reconciled(now=now)
        preferred, backup = "starlink", "teltonika"
        with outage(preferred) as read:
            if read(preferred) != 503 or read(backup) != 200:
                return outcome(1, "primary_outage_not_observed")
        # Bind only the reconciled sandbox snapshot and the isolated Memory store.
        network = wire_network_intelligence(
            twin_graph=self.twin.graph(), twin_registry=self.twin.registry,
            memory_store=self.predictive.memory,
        )
        advisory = network.wan_brief(
            multiwan_snapshot={"preferred": preferred, "paths": {
                preferred: {"role": "primary", "wan_status": "down"},
                backup: {"role": "backup", "wan_status": "healthy", "active": True},
            }}, now=now,
        )
        if (advisory.active_wan != backup or advisory.preferred_wan != preferred
                or advisory.failover_wan != backup or advisory.physical_writes
                or advisory.execution_authorization or advisory.overwrites_multiwan_v10):
            return outcome(1, "unexpected_wan_policy")
        primary = self.twin.registry.get_by_adapter(preferred)
        if not primary:
            return outcome(1, "primary_missing", unavailable=True)
        event = infrastructure_event(type="device.health", source="isolated_wan", subject=preferred,
            observed_at=now, evidence_class="hermetic", payload={"status": "down", "backup": backup})
        self.bus.publish(event)
        saved = self.store.get(event["event_id"])
        impact = self.twin.incident_impact_analysis(event["event_id"], [preferred])
        if (not saved or saved["payload"].get("status") != "down"
                or primary.asset.id not in impact["origin_asset_ids"] or impact.get("physical_writes") is not False):
            return outcome(1, "wan_evidence_missing")
        service = self.predictive.intelligence
        if not service:
            return outcome(1, "memory_unbound", unavailable=True)
        service.remember_incident(incident_id=event["event_id"], fingerprint="lab-starlink",
                                  status="open", evidence_ids=(event["event_id"],), now=now)
        record = self.predictive.memory.get_incident(event["event_id"])
        if not record or event["event_id"] not in record.evidence_ids:
            return outcome(1, "wan_memory_not_saved")
        loss = network.path_loss_context(wan_path=preferred, now=now)
        history = network.historical_wan_incidents(fingerprint="lab-starlink", now=now)
        if (loss.origin_asset_id != primary.asset.id or not loss.evidence_ids
                or loss.readiness == "unavailable" or not loss.simulation_only
                or loss.physical_writes or loss.execution_authorization or loss.authority != "none"):
            return outcome(1, "network_twin_origin_unverified")
        if (history.readiness == "unavailable" or history.invented_data
                or history.authority != "none" or history.execution_authorization
                or not any(item.get("incident_id") == event["event_id"]
                           and event["event_id"] in item.get("evidence_ids", ())
                           for item in history.incidents)):
            return outcome(1, "network_memory_incident_unverified")
        return outcome(1, "hermetic_wan_advisory", dict(
            active=backup, event_id=event["event_id"], impact=impact,
            simulated_origin=loss.origin_asset_id, path_readiness=loss.readiness,
            history_readiness=history.readiness,
        ))

    def _sc4_qnap_plex(self, now):
        with outage("qnap_ts673a") as read:
            if read("qnap_ts673a") != 503 or read("plex") != 503:
                return outcome(4, "missing_lab_dependency_impact")
        return self._qnap_plex_impact(now)

    def _sc5_fibaro(self, now):
        device, ap = "fibaro_hc3", "zyxel_nwa210ax"
        network = InMemoryNetworkObserve()
        svc = Phase9SmartHomeObserve(
            InMemorySmartHomeObserve([fibaro_observe_double(device, status="offline", now=now)]),
            network, publisher=self.bus,
        )
        enrollment = [{"site": "bernolakovo", "device": device, "depends_on": ap}]
        before = svc.correlate_dependencies(enrollment, now=now)
        mark = self.store.high_water_mark()
        network.set_ap(ap, "DOWN")
        rows = svc.observe_devices(now=now)
        signal, = svc.correlate_dependencies(enrollment, now=now)
        events = [e for e in self.store.list_since(sequence=mark)
                  if e["type"] == "smarthome.dependency_signal" and e["subject"] == device
                  and e["payload"].get("signal_id") == signal.id]
        if (before[0].cause_kind != "unknown" or not rows[0].actuation_blocked
                or signal.cause_kind != "wireless_ap_unavailable" or not signal.evidence_ids
                or signal.open_independent_incident or signal.automatic_device_restart or not events):
            return outcome(5, "invalid_ap_correlation")
        return outcome(5, "hermetic_fibaro_ap_correlation",
                       dict(cause=signal.cause_kind, event_id=events[0]["event_id"]))

    def _sc7_failed_remediation(self, now):
        row = checked_recovery(self.lab_report, recovered=False)
        return outcome(7, "docker_rollback_evidence", row, unavailable=self.lab_report is None)

    def _sc8_sandbox_memory(self, now):
        self.verified_incident = None
        row = checked_recovery(self.lab_report, recovered=True)
        if not row:
            return outcome(8, "missing_or_invalid_recovery", unavailable=self.lab_report is None)
        if not persist_recovery(self.predictive.memory.database, row):
            return outcome(8, "memory_readback_failed")
        self.verified_incident = row
        return outcome(8, "docker_recovery_sqlite_readback", row)

    def _sc9_backup_restore(self, now):
        if not application_smoke_available():
            return outcome(9, "isolated_application_runtime_fixture_unavailable", unavailable=True)
        return outcome(9, "isolated_sqlite_application_restore", rehearse(now))

    def _sc10_ai_fallback(self, now):
        with outage("cloud") as read:
            cloud_down = read("cloud") == 503
            local_up = read("local") == 200
        if not cloud_down or not local_up:
            return outcome(10, "provider_failure_not_observed")

        def policy(local, stop=False):
            return evaluate_hybrid_policy(HybridOptimizationGateInput(
                cloud_available=False, local_available=local, emergency_stop=stop,
            ), now=now)
        local, offline, stop = policy(True), policy(False), policy(False, True)
        if (local.path != "local" or offline.path != "deterministic" or stop.verdict != "deny"
                or any(d.verdict != "fallback" or d.authority != "none"
                       or d.recommendations_authorize_mutation for d in (local, offline))):
            return outcome(10, "unsafe_fallback")
        records = self.predictive.memory.list_by_fingerprint("lab-starlink")
        if not records:
            return outcome(10, "missing_wan_observation", unavailable=True)
        event = self.store.get(records[0].incident_id)
        if not event or event["payload"].get("status") != "down" or event["payload"].get("backup") != "teltonika":
            return outcome(10, "inconsistent_wan_observation")
        result = rca_assess({"wan_recovery": {"status": "primary_path_failed_backup_observed_healthy"}}, [], False)
        if result["automatic_write"] or not any(h["hypothesis"] == "primary_wan_failure" for h in result["hypotheses"]):
            return outcome(10, "deterministic_rca_failed")
        return outcome(10, "provider_policy_and_deterministic_rca",
                       dict(local=local.reason, offline=offline.reason, rca=result, source=event["event_id"]))

    def _sc14_ui_evidence(self, now):
        row = self.verified_incident
        if not row:
            return outcome(14, "no_verified_incident", unavailable=True)
        incident = SqliteMemoryStore(self.predictive.memory.database).get_incident(row["incident_id"])
        if not incident:
            return outcome(14, "missing_ui_memory_row")
        return outcome(14, "incident_card_component",
                       check_card(incident, row["run_id"], executable=self.chromium))
