"""Phase XXXVI — architecture boundaries, freeze, lifecycle, catalog, AI seams."""
from __future__ import annotations

import ast
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path

from resolver.architecture import (
    CANONICAL_MODULE_MAP,
    DEVICE_CATALOG,
    FORBIDDEN_DOMAIN_IMPORTS,
    CloudInferenceProvider,
    LocalInferenceProvider,
    NullAiProvider,
    RemediationLifecycleRegistry,
    RemediationRecommendation,
    assert_freeze_intact,
    assert_import_boundaries,
    assert_not_synthetic_production_evidence,
    canonical_import_path,
    catalog_snapshot,
    classify_capability,
    legacy_phase_modules,
    lifecycle_snapshot,
    production_freeze_snapshot,
    validate_startup_configuration,
)
from resolver.architecture.device_catalog import CapabilityStatus
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.recovery_orchestration import reserve_authoritative_dns_peer
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS


class Phase36Architecture(unittest.TestCase):
    def test_lifecycle_has_fifteen_unique_steps(self):
        snap = lifecycle_snapshot()
        self.assertTrue(snap["ok"])
        self.assertEqual(len(snap["steps"]), 15)
        self.assertFalse(snap["parallel_engine"])
        self.assertFalse(snap["bypasses_safety"])
        reg = RemediationLifecycleRegistry()
        self.assertIsNotNone(reg.resolve_owner("independent_verify"))
        self.assertIn("emergency_stop", reg.safety_gates())

    def test_device_catalog_unknown_is_unsupported_not_healthy(self):
        unknown = classify_capability("totally_unknown_device_xyz")
        self.assertEqual(unknown.status, CapabilityStatus.UNSUPPORTED)
        snap = catalog_snapshot()
        for row in snap["devices"]:
            if row["status"] in (
                CapabilityStatus.UNSUPPORTED.value,
                CapabilityStatus.UNVERIFIED.value,
                CapabilityStatus.NOT_DEPLOYED.value,
            ):
                self.assertIsNot(row["healthy"], True)
        self.assertGreaterEqual(len(DEVICE_CATALOG), 15)
        ids = {d.device_id for d in DEVICE_CATALOG}
        for required in (
            "mikrotik_ccr2004",
            "technitium_dns1",
            "technitium_dns2",
            "fibaro_hc3",
            "qnap_nas",
            "jira",
            "docker",
            "systemd",
        ):
            self.assertIn(required, ids)

    def test_production_freeze_intact_and_registries_empty(self):
        from resolver.domain.policies.freeze import SafetyState

        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})
        snap = production_freeze_snapshot({"INFRAOPS_DEPLOYMENT": "test"})
        self.assertTrue(snap.freeze_intact)
        self.assertEqual(snap.merge_to_main, SafetyState.BLOCKED)
        self.assertEqual(snap.nuc_deploy, SafetyState.BLOCKED)
        self.assertEqual(snap.physical_device_writes, SafetyState.BLOCKED)
        self.assertEqual(snap.synthetic_evidence_as_production, SafetyState.BLOCKED)
        self.assertEqual(snap.github_merge_protection, SafetyState.UNKNOWN)
        assert_freeze_intact(environ={"INFRAOPS_DEPLOYMENT": "test"})

    def test_startup_config_rejects_physical_write_arming(self):
        bad = validate_startup_configuration(
            {
                "INFRAOPS_DEPLOYMENT": "test",
                "INFRAOPS_ALLOW_PHYSICAL_WRITES": "1",
            }
        )
        self.assertFalse(bad.ok)
        self.assertIn("physical_writes_forbidden_under_freeze", bad.errors)
        ok = validate_startup_configuration({"INFRAOPS_DEPLOYMENT": "test"})
        self.assertTrue(ok.ok)

    def test_ai_recommendation_cannot_treat_synthetic_as_production(self):
        rec = RemediationRecommendation(
            summary="x",
            actions=("restart",),
            confidence=0.9,
            evidence_class="synthetic",
            provider="test",
            requires_safety_validation=True,
            metadata={"treat_as_production": True},
        )
        with self.assertRaises(ValueError):
            assert_not_synthetic_production_evidence(rec)
        local = LocalInferenceProvider().recommend({"id": "i1"})
        self.assertEqual(local.evidence_class, "hermetic")
        self.assertTrue(local.requires_safety_validation)
        cloud = CloudInferenceProvider().recommend({"id": "i1"})
        self.assertEqual(cloud.provider, "cloud")
        null = NullAiProvider().recommend({"id": "i1"})
        self.assertEqual(null.provider, "null")
        with self.assertRaises(ValueError):
            assert_not_synthetic_production_evidence(
                RemediationRecommendation(
                    summary="y",
                    actions=(),
                    confidence=0.1,
                    evidence_class="synthetic",
                    provider="t",
                    requires_safety_validation=False,
                )
            )

    def test_canonical_module_imports(self):
        import resolver.dns_transport as dns_transport
        import resolver.runtime_acceptance as runtime_acceptance
        import resolver.runtime_integration as runtime_integration
        import resolver.technitium_recovery as technitium_recovery
        import resolver.worker_adapters as worker_adapters

        self.assertTrue(hasattr(dns_transport, "verify_dns_peer_udp_and_tcp"))
        self.assertTrue(hasattr(worker_adapters, "continuous_worker_adapter_tick"))
        self.assertTrue(hasattr(technitium_recovery, "execute_technitium_autonomous_recovery"))
        self.assertTrue(hasattr(runtime_acceptance, "PRODUCTION_ROLLBACK_ADAPTERS"))
        self.assertTrue(hasattr(runtime_integration, "execute_supported_software_adapter"))
        self.assertFalse(hasattr(runtime_acceptance, "definitely_missing_symbol_xxxvii"))
        self.assertFalse(hasattr(runtime_integration, "definitely_missing_symbol_xxxvii"))
        for legacy, canonical in CANONICAL_MODULE_MAP.items():
            self.assertTrue(canonical.startswith("resolver."))
            self.assertTrue(legacy.startswith("resolver."))
            self.assertEqual(canonical_import_path(legacy), canonical)
        self.assertTrue(legacy_phase_modules())
        bad = validate_startup_configuration(
            {
                "INFRAOPS_DEPLOYMENT": "test",
                "INFRAOPS_ALLOW_PRODUCTION_REGISTRY_FILL": "1",
                "INFRAOPS_DEMO_SECRET": "changeme",
            }
        )
        self.assertFalse(bad.ok)
        self.assertTrue(any(e.startswith("insecure_placeholder:") for e in bad.errors))

    def test_domain_modules_forbid_http_framework_imports(self):
        root = Path(__file__).resolve().parents[1]
        path = root / "resolver" / "architecture" / "remediation_lifecycle.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        imported = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.extend(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.append(node.module)
        violations = assert_import_boundaries(
            imported, module="resolver.architecture.remediation_lifecycle"
        )
        self.assertEqual(violations, [])
        for name in imported:
            self.assertNotIn(name.split(".", 1)[0], FORBIDDEN_DOMAIN_IMPORTS)

    def test_atomic_dns_reservation_concurrent_regression(self):
        """XXXV atomic reservation must remain correct under concurrency (XXXVI.8)."""
        tmp = tempfile.mkdtemp()
        db = str(Path(tmp) / "res.sqlite")
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute(
                "CREATE TABLE resolver_cases "
                "(id TEXT, generation INTEGER, phase TEXT, grafana TEXT, PRIMARY KEY(id, generation))"
            )
            conn.execute("INSERT INTO resolver_cases VALUES ('c1',1,'resolving','firing')")
            conn.execute("INSERT INTO resolver_cases VALUES ('c2',1,'resolving','firing')")
        results = []
        now = time.time()

        def claim(peer, incident, dispatch):
            results.append(
                reserve_authoritative_dns_peer(
                    db, peer=peer, incident=incident, generation=1, dispatch=dispatch, now=now
                )
            )

        threads = [
            threading.Thread(target=claim, args=("dns1", "c1", "1" * 64)),
            threading.Thread(target=claim, args=("dns2", "c2", "2" * 64)),
            threading.Thread(target=claim, args=("dns1", "c1", "3" * 64)),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(results.count("claimed"), 1)
        with closing(sqlite3.connect(db)) as conn:
            rows = conn.execute(
                "SELECT target FROM recovery_reservations WHERE target IN ('service:dns1','service:dns2')"
            ).fetchall()
        self.assertEqual(len(rows), 1)

    def test_architecture_boundary_script(self):
        import scripts.architecture_boundaries as boundaries

        self.assertEqual(boundaries.main(), 0)

    def test_worker_phase36(self):
        from resolver.worker_adapters import continuous_worker_adapter_tick, worker_adapter_snapshot

        tick = continuous_worker_adapter_tick(
            cases=[{"id": "c0", "device": "core", "phase": "ready", "adapter": "systemd", "next_at": 1}],
            topology_by_device={"core": {"level": "P0", "rank": 0}},
            now=time.time(),
        )
        self.assertEqual(tick["phase"], 36)
        self.assertEqual(worker_adapter_snapshot()["phase"], 36)

    def test_phase_named_modules_removed_from_resolver_root(self):
        root = Path(__file__).resolve().parents[1] / "resolver"
        for name in (
            "phase23_acceptance.py",
            "phase23_dns_transport.py",
            "phase24_runtime_integration.py",
            "phase29_worker_adapters.py",
        ):
            self.assertFalse((root / name).exists(), name)

    def test_domain_contracts_and_bootstrap_wiring(self):
        from resolver.bootstrap.wiring import bootstrap_application
        from resolver.domain.contracts import RecoveryDispatch
        from resolver.domain.policies import default_freeze_policy

        self.assertTrue(default_freeze_policy().intact())
        dispatch = RecoveryDispatch("a" * 64)
        self.assertEqual(dispatch.value, "a" * 64)
        with self.assertRaises(ValueError):
            RecoveryDispatch("short")
        boot = bootstrap_application(environ={"INFRAOPS_DEPLOYMENT": "test"})
        self.assertTrue(boot.ok)
        self.assertFalse(boot.authorize_mutation)
        self.assertTrue(boot.production_registries_empty)

    def test_production_rejects_unfenced_write_escape_hatch(self):
        import os
        from unittest.mock import patch

        from resolver.executor_guard import executor_rpc_admitted

        with patch.dict(
            os.environ,
            {
                "INFRAOPS_REQUIRE_DEVICE_FENCING": "0",
                "INFRAOPS_ALLOW_UNFENCED_WRITES": "1",
                "INFRAOPS_DEPLOYMENT": "production",
            },
            clear=False,
        ), patch("resolver.executor_guard.executor_multi_quarantine_active", return_value=False):
            self.assertFalse(executor_rpc_admitted("full_auto_docker_start"))

    def test_deploy_preflight_uses_preflight_passed_token(self):
        from scripts.deployment_gates import PREFLIGHT_PASSED, evaluate_software_install_gates

        gate = evaluate_software_install_gates(
            signature_ok=True,
            authorization={
                "authorized": True,
                "scope": "software_install_only",
                "physical_writes": False,
            },
            preflight_decision=PREFLIGHT_PASSED,
            readiness_decision=None,
        )
        self.assertEqual(gate["decision"], "PREFLIGHT_OK")
        auto = Path(__file__).resolve().parents[1] / "scripts" / "auto_deploy.py"
        text = auto.read_text(encoding="utf-8")
        self.assertNotIn("preflight_decision='GO'", text)
        self.assertIn("apply_authorized_plan", text)
        self.assertNotIn("preflight_decision=deployment_gates.PREFLIGHT_PASSED", text)
        deploy = Path(__file__).resolve().parents[1] / "scripts" / "deploy.py"
        deploy_text = deploy.read_text(encoding="utf-8")
        self.assertIn("admit_preflight_for_install", deploy_text)
        preflight = Path(__file__).resolve().parents[1] / "scripts" / "production_preflight.py"
        self.assertIn('return "PREFLIGHT_PASSED"', preflight.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
