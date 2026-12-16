"""Phase 3 Digital Twin — READY integration vs Phase 2 on main.

Hermetic only. physical_writes always false. Does not claim Phase 2 Final PASS
(BUILD-003 may still HOLD). Production NO-GO.
"""
from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path
from typing import Any, Iterator, Mapping

from resolver.application.use_cases.digital_twin_platform import DigitalTwinPlatform
from resolver.bootstrap.twin_wiring import build_digital_twin_platform
from resolver.domain.contracts.events import infrastructure_event
from resolver.domain.contracts.twin import new_twin_link
from resolver.domain.policies.enforcement import evaluate_and_enforce
from resolver.domain.twin.defect_registry import TWIN_DEFECT_REGISTRY, defect_snapshot
from resolver.domain.twin.fidelity import divergence_score
from resolver.infrastructure.persistence.event_store import SqliteEventStore
from resolver.infrastructure.twin.event_projection import EventStoreTwinSource
from resolver.presentation.api.digital_twin import digital_twin_http_dispatch


class _BulkEvents:
    def __init__(self, count: int, *, subject: str = "starlink") -> None:
        self.count = count
        self.subject = subject
        self._hwm = count

    def high_water(self) -> int:
        return self._hwm

    def iter_since(self, sequence: int = 0, *, batch_size: int = 500) -> Iterator[Mapping[str, Any]]:
        batch = max(1, min(int(batch_size), 1000))
        cursor = int(sequence)
        while cursor < self.count:
            end = min(cursor + batch, self.count)
            for seq in range(cursor + 1, end + 1):
                yield {
                    "sequence": seq,
                    "type": "device.health",
                    "source": "hermetic_bulk",
                    "subject": self.subject,
                    "observed_at": 1_700_000_000.0 + seq,
                    "evidence_class": "observed",
                    "authority": "none",
                    "payload": {"status": "ok" if seq % 17 else "degraded", "n": seq},
                }
            cursor = end


class TwinScenarioIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.platform = DigitalTwinPlatform(
            enrolled_dependencies={
                "technitium_dns": ["mikrotik_crs328"],
                "mikrotik_crs328": ["mikrotik_ccr2004"],
                "plex": ["qnap_ts673a"],
                "qnap_ts673a": ["mikrotik_crs328"],
                "cloudflare_tunnel": ["ubuntu_nuc"],
                "ubuntu_nuc": ["mikrotik_crs328"],
                "starlink": ["mikrotik_ccr2004"],
                "teltonika_5g": ["mikrotik_ccr2004"],
            },
            critical_devices=["technitium_dns", "plex"],
        )

    def test_scenarios_never_authorize_physical_or_admission(self):
        out = self.platform.run_scenarios()
        self.assertTrue(out["ok"])
        self.assertFalse(out["physical_writes"])
        self.assertFalse(out["admission_auto_granted"])
        self.assertFalse(out["execution_authorization"])
        self.assertTrue(out["simulation_only"])
        self.assertEqual(out["authority"], "none")
        self.assertGreaterEqual(out["count"], 4)
        for row in out["scenarios"]:
            self.assertFalse(row["physical_writes"])
            self.assertFalse(row["admission_auto_granted"])
            self.assertTrue(row["simulation_only"])
            self.assertIn("twin_scenarios", out.get("features_extended") or [])

        dns = self.platform.run_scenarios(kind="dns_loss")
        self.assertEqual(dns["kind"], "dns_loss")
        self.assertFalse(dns["physical_writes"])
        self.assertFalse(dns.get("blast", {}).get("physical_writes", True))

    def test_inferred_link_cannot_claim_physical_verified(self):
        a = self.platform.registry.get_by_adapter("mikrotik_crs328")
        b = self.platform.registry.get_by_adapter("mikrotik_ccr2004")
        assert a and b
        with self.assertRaises(ValueError):
            new_twin_link(
                source_asset_id=a.asset.id,
                target_asset_id=b.asset.id,
                plane="physical",
                relation="neighbor",
                confidence="inferred",
                physical_attachment_verified=True,
            )
        link = new_twin_link(
            source_asset_id=a.asset.id,
            target_asset_id=b.asset.id,
            plane="physical",
            relation="neighbor",
            confidence="inferred",
            physical_attachment_verified=False,
        )
        self.assertFalse(link.physical_attachment_verified)

    def test_fidelity_never_invents_enrollment_green(self):
        # Force a healthy observed twin asset with no matching telemetry → diverge.
        state = self.platform.registry.get_by_adapter("technitium_dns")
        assert state
        self.platform.registry.upsert_asset(
            type(state)(
                asset=state.asset,
                adapter_id=state.adapter_id,
                health="healthy",
                confidence="observed",
                last_observed_at=time.time(),
                attributes=state.attributes,
            )
        )
        report = divergence_score(self.platform.registry.assets(), {})
        self.assertFalse(report["invented_enrollment_green"])
        self.assertFalse(report["physical_writes"])
        self.assertGreaterEqual(int(report["diverged"]), 1)

        live = self.platform.fidelity(
            telemetry={"technitium_dns": {"status": "unknown", "confidence": "unknown"}}
        )
        self.assertFalse(live["invented_enrollment_green"])
        self.assertIn("twin_fidelity", live["features_extended"])

    def test_twin_evidence_cannot_unlock_physical_writes(self):
        probe = self.platform.policy_gate_probe(physical_writes_requested=True)
        self.assertTrue(probe["ok"])
        self.assertTrue(probe["twin_blocked_physical"])
        self.assertFalse(probe["allow_physical"])
        self.assertFalse(probe["execution_authorization"])
        self.assertFalse(probe["admission_auto_granted"])
        self.assertFalse(probe["physical_writes"])

        # Direct Phase 2 enforcement gate — twin source cannot elevate.
        decision = evaluate_and_enforce(
            {
                "intent": "mutate",
                "operating_mode": "autonomous",
                "emergency_stop": False,
                "unified_stop_active": False,
                "freeze_intact": True,
                "physical_writes_requested": True,
                "evidence_age_seconds": 0.0,
                "budget_remaining": 1.0,
                "in_maintenance_window": True,
                "device_authorized": True,
                "action_authorized": True,
                "blast_radius_ok": True,
                "enrollment_ok": True,
                "fencing_ok": True,
                "source": "digital_twin",
            }
        )
        body = decision.as_dict()
        self.assertFalse(body.get("allow_physical"))
        self.assertFalse(body.get("execution_authorization", False))

    def test_rebuild_10k_events_no_silent_clamp(self):
        count = 10_000
        platform = DigitalTwinPlatform(
            events=_BulkEvents(count),
            enrolled_dependencies={"starlink": ["mikrotik_ccr2004"]},
        )
        out = platform.rebuild_from_events(batch_size=500)
        self.assertEqual(out["applied"], count)
        self.assertEqual(out["high_water_sequence"], count)
        self.assertFalse(out["physical_writes"])
        self.assertIn("twin_event_rebuild", out["features_extended"])
        # Asset must exist and not invent fencing green.
        state = platform.registry.get_by_adapter("starlink") or platform.registry.get_by_name("starlink")
        self.assertIsNotNone(state)
        self.assertNotEqual(getattr(state, "attributes", {}).get("fencing"), "green")

    def test_sqlite_event_store_rebuild_integration(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "twin-eda.db"
            store = SqliteEventStore(db)
            for i in range(250):
                store.append(
                    infrastructure_event(
                        type="device.health",
                        source="p2_store",
                        subject="mikrotik_ccr2004",
                        evidence_class="observed",
                        payload={"status": "ok", "i": i},
                    )
                )
            platform = build_digital_twin_platform(
                database=str(db),
                event_store=store,
                enrolled_dependencies={"mikrotik_crs328": ["mikrotik_ccr2004"]},
                collector=lambda adapter_id, ctx: {
                    "adapter_id": adapter_id,
                    "status": "Not configured",
                    "authority": "none",
                    "automatic_write": False,
                    "observed": time.time(),
                },
            )
            # Use real EventStoreTwinSource path via rebuild.
            out = platform.rebuild_from_events(batch_size=100)
            self.assertEqual(out["applied"], 250)
            self.assertFalse(out["physical_writes"])
            self.assertGreaterEqual(out["high_water_sequence"], 250)

    def test_defect_registry_p0_p1_closed_hermetic(self):
        snap = defect_snapshot()
        self.assertEqual(snap["open_p0_p1"], 0)
        ids = {d.id for d in TWIN_DEFECT_REGISTRY}
        self.assertTrue({"TWIN-001", "TWIN-002", "TWIN-003", "TWIN-004", "TWIN-005"} <= ids)
        payload = self.platform.defects()
        self.assertIn("twin_defect_registry", payload["features_extended"])

    def test_http_scenarios_and_policy_routes(self):
        status, body = digital_twin_http_dispatch(
            "/api/digital-twin/scenarios",
            authorized=True,
            platform_factory=lambda: self.platform,
        )
        self.assertEqual(status, 200)
        self.assertFalse(body["physical_writes"])

        status, body = digital_twin_http_dispatch(
            "/api/digital-twin/policy-gate",
            method="POST",
            body={"physical_writes_requested": True},
            authorized=True,
            platform_factory=lambda: self.platform,
        )
        self.assertEqual(status, 200)
        self.assertTrue(body["twin_blocked_physical"])
        self.assertFalse(body["allow_physical"])

    def test_topology_change_publish_advisory_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "twin-chg.db"
            store = SqliteEventStore(db)
            # Seed prior health so fingerprint drift can emit a change.
            store.append(
                infrastructure_event(
                    type="device.health",
                    source="seed",
                    subject="mikrotik_ccr2004",
                    evidence_class="observed",
                    payload={"status": "ok", "config_fingerprint": "fp-a"},
                )
            )
            fingerprints = {"fp": "fp-a"}

            def _collector(adapter_id: str, ctx: dict | None = None) -> Mapping[str, Any]:
                # FleetAdapterProbe dispatches runtime ids (e.g. ccr2004), not catalog ids.
                fp = fingerprints["fp"]
                is_ccr = adapter_id in ("ccr2004", "mikrotik_ccr2004")
                return {
                    "adapter_id": adapter_id,
                    "status": "ok" if is_ccr else "Not configured",
                    "config_fingerprint": fp if is_ccr else None,
                    "authority": "none",
                    "automatic_write": False,
                    "observed": time.time(),
                    "honesty_class": "PARTIAL" if adapter_id in ("ubuntu_nuc", "docker", "raspberry_pi") else None,
                }

            platform = build_digital_twin_platform(
                database=str(db),
                event_store=store,
                enrolled_dependencies={"mikrotik_crs328": ["mikrotik_ccr2004"]},
                collector=_collector,
            )
            first = platform.reconcile()
            self.assertFalse(first["physical_writes"])
            fingerprints["fp"] = "fp-b"
            second = platform.reconcile()
            self.assertFalse(second["physical_writes"])
            self.assertGreaterEqual(int(second.get("topology_change_count") or 0), 1)
            pub = second.get("topology_change_publish") or {}
            self.assertFalse(pub.get("physical_writes", True))
            self.assertFalse(pub.get("admission_auto_granted", True))
            # Advisory twin.topology_change rows must exist on the shared store.
            twin_events = [
                e
                for e in EventStoreTwinSource(store).iter_since(0, batch_size=500)
                if e.get("type") == "twin.topology_change"
            ]
            self.assertGreaterEqual(len(twin_events), 1)
            self.assertTrue(all(e.get("authority") == "none" for e in twin_events))
            changes = platform.topology_changes(limit=20)
            self.assertGreaterEqual(changes["count"], 1)
            self.assertFalse(changes["physical_writes"])

            status, body = digital_twin_http_dispatch(
                "/api/digital-twin/topology-changes",
                authorized=True,
                platform_factory=lambda: platform,
            )
            self.assertEqual(status, 200)
            self.assertGreaterEqual(body["count"], 1)

    def test_nuc_docker_probe_honesty_partial(self):
        from resolver.infrastructure.twin.adapter_probes import FleetAdapterProbe

        probe = FleetAdapterProbe(
            collector=lambda adapter_id, ctx: {
                "adapter_id": adapter_id,
                "status": "Not configured",
                "authority": "none",
                "automatic_write": False,
            }
        )
        nuc = probe.probe("ubuntu_nuc")
        docker = probe.probe("docker")
        self.assertEqual(nuc.get("honesty_class"), "PARTIAL")
        self.assertIn("nuc", str(nuc.get("residual") or ""))
        self.assertEqual(docker.get("honesty_class"), "PARTIAL")
        self.assertFalse(nuc.get("physical_writes", True))
        self.assertFalse(docker.get("physical_writes", True))


if __name__ == "__main__":
    unittest.main()
