"""Architecture enforcement: layers, cycles, policy bypass and domain purity."""
from __future__ import annotations

import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESOLVER = ROOT / "resolver"


class ArchitectureEnforcementTests(unittest.TestCase):
    def test_architecture_boundaries_script_clean(self):
        import subprocess
        import sys

        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "architecture_boundaries.py")],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("ARCHITECTURE_BOUNDARY_OK", proc.stdout)

    def test_production_naming_gate_detects_new_remediation_names(self):
        import tempfile
        from scripts.architecture_boundaries import check_production_module_names

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            names = ("round13_fix.py", "wave_36_remediation.py", "phase2_extra.py",
                     "audit_13_fix.py", "aud_r4_fix.py", "final_patch.py",
                     "temporary_adapter.py", "provider_hotfix.py", "provider_fix_v2.py",
                     "runtime_new.py", "r11_provider.py", "p0_remediation.py",
                     "p2e_architecture.py", "provider_workaround.py", "ProviderAdapter.py",
                     "provider-adapter.py")
            for name in names:
                (root / name).touch()
            for name in ("audit_retention.py", "preventive_remediation.py", "runtime_v233.py", "ntp4_protocol.py"):
                (root / name).touch()
            legacy = root / "bootstrap" / "phase2_wiring.py"
            legacy.parent.mkdir()
            legacy.touch()
            errors = check_production_module_names(root)
            self.assertEqual(set(errors), {f"prohibited_production_module_name:{name}" for name in names})

    def test_production_naming_gate_checks_nested_packages(self):
        import tempfile
        from scripts.architecture_boundaries import check_production_module_names

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("application/round13_fix/service.py", "wave_36/inner/service.py",
                         "BadPackage/service.py", "bad-package/service.py",
                         "audit_retention/service.py", "migration_v2/service.py"):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            (root / "application/round13_fix/other.py").touch()
            self.assertEqual(set(check_production_module_names(root)), {
                "prohibited_production_package_name:application/round13_fix",
                "prohibited_production_package_name:wave_36",
                "prohibited_production_package_name:BadPackage",
                "prohibited_production_package_name:bad-package",
            })

    def test_operational_naming_gate_checks_paths_and_exact_exceptions(self):
        import tempfile
        from scripts.architecture_boundaries import check_operational_module_names

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            names = ("source/r11_adapter.py", "source/wave36/pipeline.py",
                     "scripts/aud_r4_09_scan.py", "scripts/temporary_tool.py",
                     "scripts/BadName.py", "scripts/hotfix/service.py")
            for name in (*names, "scripts/aud_r4_08_prod_staging_accept.py",
                         "scripts/stage-watchdog.py", "source/infraops-executor-v24.py",
                         "scripts/audit_retention.py", "source/runtime_v233.py"):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            self.assertEqual(set(check_operational_module_names(root)), {
                "prohibited_operational_module_name:source/r11_adapter.py",
                "prohibited_operational_module_name:scripts/aud_r4_09_scan.py",
                "prohibited_operational_module_name:scripts/temporary_tool.py",
                "prohibited_operational_module_name:scripts/BadName.py",
                "prohibited_operational_package_name:source/wave36",
                "prohibited_operational_package_name:scripts/hotfix",
            })

    def test_test_naming_gate_checks_modules_and_nested_packages(self):
        import tempfile
        from scripts.architecture_boundaries import check_test_module_names

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("tests/test_valid_name.py", "tests/valid_package/test_runtime_v233.py",
                         "tests/audit_retention/test_good.py", "tests/migration_v2/test_good.py",
                         "tests/test_phase21_coverage_gaps.py", "tests/test_phase21_new_case.py",
                         "tests/nested/test_phase21_coverage_gaps.py", "tests/test_hotfix.py",
                         "tests/test_round11_fix.py", "tests/test_workaround.py", "tests/test_new.py",
                         "tests/TestBad.py", "tests/test-bad.py", "tests/BadPackage/test_good.py",
                         "tests/bad-package/test_good.py", "tests/phase39/test_good.py",
                         "tests/valid_package/aud_r4/test_good.py", "tests/workaround/test_good.py"):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            self.assertEqual(set(check_test_module_names(root)), {
                "prohibited_test_module_name:tests/TestBad.py",
                "prohibited_test_module_name:tests/test-bad.py",
                "prohibited_test_module_name:tests/test_phase21_new_case.py",
                "prohibited_test_module_name:tests/nested/test_phase21_coverage_gaps.py",
                "prohibited_test_module_name:tests/test_hotfix.py",
                "prohibited_test_module_name:tests/test_round11_fix.py",
                "prohibited_test_module_name:tests/test_workaround.py",
                "prohibited_test_module_name:tests/test_new.py",
                "prohibited_test_package_name:tests/BadPackage",
                "prohibited_test_package_name:tests/bad-package",
                "prohibited_test_package_name:tests/phase39",
                "prohibited_test_package_name:tests/valid_package/aud_r4",
                "prohibited_test_package_name:tests/workaround",
            })

    def test_legacy_test_name_exceptions_match_existing_debt(self):
        from scripts.architecture_boundaries import LEGACY_TEST_MODULES, PROHIBITED_MODULE_NAME

        existing = {
            path.relative_to(ROOT).as_posix()
            for path in (ROOT / "tests").rglob("*.py")
            if "__pycache__" not in path.parts and PROHIBITED_MODULE_NAME.search(path.stem)
        }
        self.assertEqual(LEGACY_TEST_MODULES, existing)

    def test_migrated_phase9_paths_are_no_longer_exempt(self):
        import tempfile
        from scripts.architecture_boundaries import check_production_module_names
        from resolver.architecture.layers import assert_import_boundaries

        paths = (
            "bootstrap/phase9_wiring.py",
            "application/use_cases/phase9_incident_intelligence.py",
            "application/use_cases/phase9_smarthome_observe.py",
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for path in paths:
                target = root / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.touch()
            self.assertEqual(set(check_production_module_names(root)), {
                f"prohibited_production_module_name:{path}" for path in paths
            })
        for module in (
            "resolver.application.use_cases.incident_intelligence",
            "resolver.application.use_cases.smart_home_observe",
            "resolver.bootstrap.smart_home_incident_wiring",
        ):
            self.assertEqual(assert_import_boundaries(["sqlite3"], module=module),
                             [f"{module}:forbidden_import:sqlite3"])

    def test_provider_ownership_gate_rejects_misplacement_and_duplicates(self):
        import tempfile
        from scripts.architecture_boundaries import check_provider_ownership

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            domain = root / "domain" / "contracts" / "provider_inference.py"
            transport = root / "infrastructure" / "transports" / "provider_http.py"
            domain.parent.mkdir(parents=True)
            transport.parent.mkdir(parents=True)
            domain.write_text("class ProviderResponse: pass\ndef normalize_provider_usage(): pass\ndef classify_provider_error(): pass\n", encoding="utf-8")
            transport.write_text("class HttpProviderTransport: pass\nclass ProviderTransportConfig: pass\nclass ProviderTransportError: pass\n", encoding="utf-8")
            self.assertEqual(check_provider_ownership(root), [])
            misplaced = root / "provider_copy.py"
            misplaced.write_text("class HttpProviderTransport: pass\n", encoding="utf-8")
            errors = check_provider_ownership(root)
            self.assertEqual(len(errors), 1)
            self.assertIn("provider_ownership:HttpProviderTransport:", errors[0])
            self.assertIn("provider_copy.py", errors[0])
            transport.unlink()
            self.assertTrue(any("ProviderTransportConfig" in item for item in check_provider_ownership(root)))

    def test_domain_catalog_has_no_infra_imports(self):
        forbidden = {"sqlite3", "flask", "requests", "httpx", "paramiko", "docker"}
        for rel in (
            "domain/contracts/catalog.py",
            "domain/contracts/events.py",
            "domain/contracts/capability.py",
            "domain/policies/enforcement.py",
            "domain/policies/advisory.py",
        ):
            tree = ast.parse((RESOLVER / rel).read_text(encoding="utf-8"))
            imported = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imported.add(alias.name.split(".", 1)[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module.split(".", 1)[0])
            self.assertFalse(imported & forbidden, f"{rel} imports {imported & forbidden}")

    def test_domain_does_not_import_infrastructure_package(self):
        for path in (RESOLVER / "domain").rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(
                "resolver.infrastructure",
                text,
                f"{path} must not import infrastructure",
            )

    def test_enforcement_blocks_bypass_paths(self):
        from resolver.domain.policies.enforcement import evaluate_and_enforce

        for path in ("legacy", "worker", "adapter", "retry", "recovery"):
            d = evaluate_and_enforce(
                {
                    "intent": "mutate",
                    "path_kind": path,
                    "emergency_stop": False,
                    "unified_stop_active": False,
                    "freeze_intact": True,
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
            self.assertFalse(d.allow)
            self.assertEqual(d.halt_reason, "bypass_blocked")

    def test_no_second_claim_execution_duplicate_in_domain(self):
        """Admission remains sole CAS mutation claim — domain must not redefine it."""
        hits = []
        for path in (RESOLVER / "domain").rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            if "def claim_execution" in text:
                hits.append(str(path))
        self.assertEqual(hits, [])

    def test_composition_root_forbids_physical_writes(self):
        from resolver.application.orchestration.composition import build_runtime_ports

        with self.assertRaises(RuntimeError):
            build_runtime_ports(allow_physical_writes=True)
        ports = build_runtime_ports()
        self.assertFalse(ports.allow_physical_writes)
        self.assertIn("discovery", __import__(
            "resolver.application.orchestration.composition", fromlist=["RUNTIME_SEAMS"]
        ).RUNTIME_SEAMS)

    def test_runtime_seams_cover_major_symbols(self):
        from resolver.application.orchestration.composition import RUNTIME_SEAMS, load_seam

        self.assertGreaterEqual(len(RUNTIME_SEAMS), 8)
        # Persistence seam should resolve at least resolver_settings when runtime loads.
        # Importing resolver.runtime is heavy; just verify seam map keys.
        for key in (
            "orchestration",
            "discovery",
            "incident",
            "policy",
            "events",
            "recovery",
            "evidence",
            "persistence",
            "integrations",
        ):
            self.assertIn(key, RUNTIME_SEAMS)
            self.assertTrue(RUNTIME_SEAMS[key])


if __name__ == "__main__":
    unittest.main()
