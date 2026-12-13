"""Phase XXXVII — deep bug hunt regressions (false positives, freeze, boundaries)."""
from __future__ import annotations

import ast
import os
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from resolver.architecture.dependency_graph import build_dependency_graph, strongly_connected_components
from resolver.architecture.layers import TEMPORARY_WILDCARD_EXCEPTIONS, layer_edge_allowed
from resolver.architecture.production_freeze import mutations_admitted, production_freeze_snapshot
from resolver.architecture.remediation_lifecycle import RemediationLifecycleRegistry, lifecycle_snapshot
from resolver.bootstrap.wiring import ApplicationContainer, bootstrap_application
from resolver.domain.policies.freeze import SafetyState
from resolver.recovery_orchestration import reserve_authoritative_dns_peer


ROOT = Path(__file__).resolve().parents[1]


class Phase37FalsePositiveTests(unittest.TestCase):
    def test_no_or_true_assertions_in_architecture_tests(self):
        text = (ROOT / "tests" / "test_phase36_architecture.py").read_text(encoding="utf-8")
        self.assertNotIn(" or True)", text)
        self.assertNotIn(" or True,", text)

    def test_broken_alias_export_would_fail(self):
        import resolver.runtime_acceptance as runtime_acceptance
        import resolver.runtime_integration as runtime_integration

        self.assertTrue(hasattr(runtime_acceptance, "PRODUCTION_ROLLBACK_ADAPTERS"))
        self.assertTrue(hasattr(runtime_integration, "execute_supported_software_adapter"))
        # Negative: missing attributes must be false.
        self.assertFalse(hasattr(runtime_acceptance, "not_an_export_" + "xxxvii"))
        self.assertFalse(hasattr(runtime_integration, "not_an_export_" + "xxxvii"))

    def test_intentionally_broken_freeze_fails_intact(self):
        snap = production_freeze_snapshot(
            {
                "INFRAOPS_DEPLOYMENT": "test",
                "INFRAOPS_ALLOW_PHYSICAL_WRITES": "1",
            }
        )
        self.assertFalse(snap.freeze_intact)
        self.assertEqual(snap.physical_device_writes, SafetyState.ALLOWED)


class Phase37FreezeTests(unittest.TestCase):
    def test_github_merge_protection_is_unknown_without_external_proof(self):
        snap = production_freeze_snapshot({"INFRAOPS_DEPLOYMENT": "test"})
        self.assertEqual(snap.github_merge_protection, SafetyState.UNKNOWN)
        self.assertTrue(any("independent_verification" in e for e in snap.evidence))

    def test_mutation_bypass_env_blocked(self):
        env = {
            "INFRAOPS_DEPLOYMENT": "production",
            "INFRAOPS_ALLOW_UNFENCED_WRITES": "1",
        }
        snap = production_freeze_snapshot(env)
        self.assertFalse(snap.freeze_intact)
        self.assertFalse(mutations_admitted(environ=env))


class Phase37BoundaryTests(unittest.TestCase):
    def test_domain_cannot_depend_on_infrastructure(self):
        self.assertFalse(
            layer_edge_allowed(
                "resolver.domain.policies.freeze",
                "resolver.infrastructure.persistence.dns_reservation",
            )
        )

    def test_negative_fixture_rejects_forbidden_edge(self):
        # Simulated forbidden edge must be rejected.
        self.assertFalse(
            layer_edge_allowed(
                "resolver.application.ports.recovery",
                "resolver.infrastructure.persistence.dns_reservation",
            )
        )

    def test_graph_reports_no_wildcards(self):
        graph = build_dependency_graph(ROOT)
        unexpected = [w for w in graph.wildcard_imports if w not in TEMPORARY_WILDCARD_EXCEPTIONS]
        self.assertEqual(unexpected, [])

    def test_architecture_boundaries_script_ok(self):
        import scripts.architecture_boundaries as boundaries

        self.assertEqual(boundaries.main(), 0)


class Phase37LifecycleTests(unittest.TestCase):
    def test_owners_resolve_to_callables(self):
        reg = RemediationLifecycleRegistry()
        self.assertEqual(reg.verify_owners(), [])
        self.assertTrue(reg.require_complete())
        snap = lifecycle_snapshot()
        self.assertTrue(snap["ok"])
        self.assertFalse(snap["parallel_engine"])
        self.assertFalse(snap["bypasses_safety"])
        # R3: step 4 owner is the request-local façade entrypoint.
        step4 = next(s for s in snap["steps"] if s["id"] == "incident_correlation")
        self.assertEqual(
            step4["owner_module"],
            "resolver.application.use_cases.incident_correlation_facade",
        )
        self.assertEqual(step4["owner_symbol"], "correlate_open_incidents")
        self.assertIn("correlate_open_incidents", snap["correlation_api_entrypoint"])


    def test_missing_owner_is_detected(self):
        from resolver.architecture.remediation_lifecycle import LifecycleStep, REMEDIATION_LIFECYCLE_STEPS

        bad = LifecycleStep(
            1,
            "incident_detection",
            "x",
            "resolver.continuous_inspection",
            "this_symbol_does_not_exist_xxxvii",
            "none",
        )
        steps = (bad,) + tuple(s for s in REMEDIATION_LIFECYCLE_STEPS if s.id != "incident_detection")
        reg = RemediationLifecycleRegistry(steps=steps)
        errors = reg.verify_owners()
        self.assertTrue(any("incident_detection" in e for e in errors))
        self.assertFalse(reg.require_complete())


class Phase37BootstrapTests(unittest.TestCase):
    def test_rejects_invalid_configuration(self):
        with self.assertRaises(RuntimeError):
            bootstrap_application(
                environ={
                    "INFRAOPS_DEPLOYMENT": "test",
                    "INFRAOPS_ALLOW_PHYSICAL_WRITES": "1",
                }
            )

    def test_typed_container(self):
        boot = bootstrap_application(environ={"INFRAOPS_DEPLOYMENT": "test"})
        self.assertIsInstance(boot, ApplicationContainer)
        self.assertTrue(boot.ok)
        self.assertTrue(boot.production_registries_empty)


class Phase37MonolithSplitTests(unittest.TestCase):
    def test_planning_module_exports_transports_and_evidence(self):
        from resolver import software_rollback_planning as planning
        from resolver import software_rollback_contracts as contracts

        self.assertTrue(hasattr(planning, "validate_independent_evidence"))
        self.assertTrue(hasattr(planning, "SystemdStartTransport"))
        self.assertTrue(hasattr(contracts, "execute_software_contract"))
        self.assertIs(contracts.SystemdStartTransport, planning.SystemdStartTransport)

    def test_runtime_package_twins_exist(self):
        from resolver.runtime_forward_resume import resume_completed_forward_dispatch
        from resolver.runtime_schemas import resolver_jira_outbox_schema

        self.assertTrue(callable(resume_completed_forward_dispatch))
        self.assertTrue(callable(resolver_jira_outbox_schema))


class Phase37PresentationTests(unittest.TestCase):

    def test_ready_payload_never_authorizes_mutation(self):
        from resolver.presentation.api.health import health_payload, ready_payload

        ready = ready_payload(
            stop_active=False,
            trusted_database=True,
            freeze_intact=True,
        )
        self.assertTrue(ready["ready"])
        self.assertFalse(ready["authorize_mutation"])
        blocked = ready_payload(
            stop_active=True,
            trusted_database=True,
            freeze_intact=True,
        )
        self.assertFalse(blocked["ready"])
        self.assertIn("emergency_stop", blocked["blockers"])
        self.assertFalse(health_payload(ok=True)["authorize_mutation"])


class Phase37ConcurrencyTests(unittest.TestCase):
    def test_dns_reservation_multiprocess_style_threads(self):
        tmp = tempfile.mkdtemp()
        db = str(Path(tmp) / "res.sqlite")
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute(
                "CREATE TABLE resolver_cases "
                "(id TEXT PRIMARY KEY, generation INTEGER, phase TEXT, grafana TEXT)"
            )
            conn.execute(
                "INSERT INTO resolver_cases VALUES ('inc',1,'resolving','firing')"
            )
        results = []

        def claim(peer, dispatch):
            results.append(
                reserve_authoritative_dns_peer(
                    db, peer=peer, incident="inc", generation=1, dispatch=dispatch, now=1000.0
                )
            )

        t1 = threading.Thread(target=claim, args=("dns1", "a" * 64))
        t2 = threading.Thread(target=claim, args=("dns2", "b" * 64))
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        self.assertEqual(results.count("claimed"), 1)
        self.assertIn("redundancy_exclusion", results)

    def test_dns_reservation_multiprocess_crash_safe(self):
        """Two OS processes: at most one claim; loser sees exclusion (no orphan pair)."""
        import multiprocessing as mp

        tmp = tempfile.mkdtemp()
        db = str(Path(tmp) / "mp.sqlite")
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute(
                "CREATE TABLE resolver_cases "
                "(id TEXT PRIMARY KEY, generation INTEGER, phase TEXT, grafana TEXT)"
            )
            conn.execute(
                "INSERT INTO resolver_cases VALUES ('inc',1,'resolving','firing')"
            )

        def _worker(peer, dispatch, path, queue):
            try:
                queue.put(
                    reserve_authoritative_dns_peer(
                        path,
                        peer=peer,
                        incident="inc",
                        generation=1,
                        dispatch=dispatch,
                        now=2000.0,
                    )
                )
            except Exception as exc:  # noqa: BLE001
                queue.put(f"error:{exc}")

        q: mp.Queue = mp.Queue()
        procs = [
            mp.Process(target=_worker, args=("dns1", "c" * 64, db, q)),
            mp.Process(target=_worker, args=("dns2", "d" * 64, db, q)),
        ]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=30)
            self.assertFalse(p.is_alive())
            self.assertEqual(p.exitcode, 0)
        outcomes = [q.get(timeout=5), q.get(timeout=5)]
        self.assertEqual(outcomes.count("claimed"), 1)
        self.assertTrue(
            any(o in ("redundancy_exclusion", "busy", "duplicate") for o in outcomes)
        )
        with closing(sqlite3.connect(db)) as conn:
            rows = conn.execute(
                "SELECT target,state FROM recovery_reservations"
            ).fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][1], "claimed")

    def test_dns_reconcile_quarantines_stale_peer_claims(self):
        from resolver.recovery_orchestration import (
            reconcile_authoritative_dns_reservations,
            recovery_reservation_schema,
        )

        tmp = tempfile.mkdtemp()
        db_path = str(Path(tmp) / "res.sqlite")
        with closing(sqlite3.connect(db_path)) as db, db:
            recovery_reservation_schema(db)
            db.execute(
                "CREATE TABLE resolver_cases "
                "(id TEXT PRIMARY KEY, generation INTEGER, phase TEXT, grafana TEXT)"
            )
            db.execute(
                "INSERT INTO resolver_cases VALUES ('inc',1,'escalated','firing')"
            )
            db.execute(
                "INSERT INTO recovery_reservations VALUES (?,?,?,?,?,?)",
                ("service:dns1", "inc", 1, "c" * 64, 1000.0, "claimed"),
            )
            n = reconcile_authoritative_dns_reservations(db, 2000.0)
            state = db.execute(
                "SELECT state FROM recovery_reservations WHERE target='service:dns1'"
            ).fetchone()[0]
        self.assertEqual(n, 1)
        self.assertEqual(state, "quarantined")

    def test_legacy_dns_slot_blocks_authoritative_claim(self):
        tmp = tempfile.mkdtemp()
        db = str(Path(tmp) / "res.sqlite")
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute(
                "CREATE TABLE resolver_cases "
                "(id TEXT PRIMARY KEY, generation INTEGER, phase TEXT, grafana TEXT)"
            )
            conn.execute(
                "INSERT INTO resolver_cases VALUES ('inc',1,'resolving','firing')"
            )
            conn.execute(
                """CREATE TABLE dns_recovery_reservation (
                    slot INTEGER PRIMARY KEY, role TEXT, dispatch TEXT, created REAL, state TEXT)"""
            )
            conn.execute(
                "INSERT INTO dns_recovery_reservation VALUES (1,?,?,?,?)",
                ("dns1", "d" * 64, 1000.0, "claimed"),
            )
        out = reserve_authoritative_dns_peer(
            db, peer="dns2", incident="inc", generation=1, dispatch="e" * 64, now=1000.0
        )
        self.assertEqual(out, "legacy_slot_active")

    def test_fail_closed_emergency_stop_default_exported(self):
        from resolver.application.workers.continuous_adapters import (
            _fail_closed_emergency_stop_probe,
        )

        self.assertTrue(callable(_fail_closed_emergency_stop_probe))

    def test_production_adapter_states_explicit(self):
        from resolver.architecture.device_catalog import (
            CapabilityStatus,
            ProductionAdapterState,
            catalog_snapshot,
            production_adapter_state,
        )

        self.assertEqual(
            production_adapter_state(
                CapabilityStatus.SUPPORTED_RO, configured=True
            ),
            ProductionAdapterState.READY_READ_ONLY,
        )
        self.assertEqual(
            production_adapter_state(
                CapabilityStatus.SUPPORTED_ENROLLED,
                configured=True,
                freeze_blocks_writes=True,
            ),
            ProductionAdapterState.READY_READ_ONLY,
        )
        self.assertEqual(
            production_adapter_state(
                CapabilityStatus.UNVERIFIED, configured=False
            ),
            ProductionAdapterState.DISABLED_MISSING_CONFIGURATION,
        )
        snap = catalog_snapshot()
        self.assertIn("production_adapter_states", snap)
        self.assertTrue(all("production_adapter_state" in d for d in snap["devices"]))

    def test_shadow_operating_mode_alias(self):
        from resolver.operating_modes import resolve_operating_mode

        shadow = resolve_operating_mode(mode="shadow")
        self.assertEqual(shadow["name"], "Monitoring Only")
        self.assertFalse(shadow["mutations"])
        self.assertEqual(shadow["activation"], "shadow")
        auto = resolve_operating_mode(mode="with_rollback")
        self.assertEqual(auto["name"], "Autonomous")
        self.assertTrue(auto["rollback_on_failure"])


if __name__ == "__main__":
    unittest.main()
