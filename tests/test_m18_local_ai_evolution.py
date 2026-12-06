"""F99–F104 foundations: AI hardware, scheduler, evaluation, fine-tune, backlog, evolution."""
import tempfile
import unittest
from pathlib import Path

from resolver.local_ai_hardware import assess_hardware, local_ai_hardware_collect, local_ai_hardware_enrollment, local_ai_hardware_snapshot
from resolver.ai_compute_scheduler import ai_compute_scheduler_collect, ai_compute_scheduler_enrollment, ai_compute_scheduler_snapshot, schedule_jobs
from resolver.infra_model_evaluation import build_evaluation_dataset, evaluate_model_outputs, infra_model_evaluation_collect, infra_model_evaluation_snapshot, sanitize_record
from resolver.local_model_finetune import local_model_finetune_collect, local_model_finetune_enrollment, local_model_finetune_snapshot, prepare_finetune_export
from resolver.engineering_backlog import analyze_engineering_opportunities, engineering_backlog_collect, engineering_backlog_enrollment, engineering_backlog_snapshot
from resolver.infrastructure_evolution import infrastructure_evolution_collect, infrastructure_evolution_enrollment, infrastructure_evolution_snapshot, plan_evolution


class LocalAiHardwareTests(unittest.TestCase):
    def test_nuc_always_on_and_no_desktop_gpu_assumption(self):
        with self.assertRaises(ValueError):
            local_ai_hardware_enrollment([{"device": "gpu-desktop", "role": "future_gpu", "dedicated": True}])
        enrollment = local_ai_hardware_enrollment([
            {"device": "nuc", "role": "control_plane", "dedicated": False},
            {"device": "future-gpu", "role": "future_gpu", "dedicated": False, "gpu_expected": True},
        ])
        planned = assess_hardware(enrollment[1], {})
        self.assertEqual(planned["status"], "planned")
        self.assertFalse(planned["desktop_gpu_assumed_dedicated"])
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            local_ai_hardware_collect(db, enrollment, [{"device": "nuc", "cpu": "i5"}], 10)
            self.assertFalse(local_ai_hardware_snapshot(db, 10)["desktop_gpu_assumed_dedicated"])


class AiComputeSchedulerTests(unittest.TestCase):
    def test_defers_for_protected_and_requires_idle_protection(self):
        with self.assertRaises(ValueError):
            ai_compute_scheduler_enrollment([{"control_plane": "nuc", "wol_enabled": True, "cloud_permitted": False, "idle_shutdown_protected": False}])
        enrollment = [{"control_plane": "nuc", "wol_enabled": True, "cloud_permitted": False, "idle_shutdown_protected": True}]
        result = schedule_jobs(
            enrollment,
            [{"job_id": "j1", "kind": "gpu_inference", "priority": "normal"}],
            compute_ready=True,
            model_ready=True,
            protected_active=True,
        )
        self.assertTrue(result["deferred"])
        self.assertFalse(result["interrupt_protected_work"])
        self.assertTrue(result["idle_shutdown_protected"])


class InfraModelEvaluationTests(unittest.TestCase):
    def test_sanitizes_sensitive_fields(self):
        cleaned = sanitize_record({"token": "secret", "domain": "mikrotik", "nested": {"password": "x", "ok": 1}})
        self.assertNotIn("token", cleaned)
        self.assertNotIn("password", cleaned["nested"])
        self.assertEqual(cleaned["nested"]["ok"], 1)
        enrollment = [{"case_id": "c1", "domain": "mikrotik_routing", "incident_fingerprint": "a" * 16}]
        dataset = build_evaluation_dataset(enrollment, {"a" * 16: {"token": "x", "root": "wan"}})
        self.assertFalse(dataset["sensitive_exported"])
        self.assertNotIn("token", dataset["cases"][0]["sanitized"])
        report = evaluate_model_outputs(dataset, {"c1": {"root_cause_accuracy": True, "safety": True}})
        self.assertEqual(report["metrics"]["root_cause_accuracy"]["passed"], 1)


class LocalModelFinetuneTests(unittest.TestCase):
    def test_requires_provenance_and_blocks_safety_rewrite(self):
        enrollment = [
            {"dataset_id": "train1", "split": "train", "export_format": "lora", "sanitized": True, "outcome_validated": True},
            {"dataset_id": "eval1", "split": "eval", "export_format": "qlora", "sanitized": True},
        ]
        local_model_finetune_enrollment(enrollment)
        with self.assertRaises(ValueError):
            prepare_finetune_export(enrollment, [], {"verified": True, "operator_approved": True})
        with self.assertRaises(ValueError):
            prepare_finetune_export(
                enrollment,
                [
                    {"dataset_id": "train1", "success": True, "payload": {"x": 1}},
                    {"dataset_id": "eval1", "success": False, "payload": {"x": 2}},
                ],
                {"verified": False, "operator_approved": True},
            )
        result = prepare_finetune_export(
            enrollment,
            [
                {"dataset_id": "train1", "success": True, "payload": {"x": 1, "safety_policy": "hack"}},
                {"dataset_id": "eval1", "success": False, "payload": {"x": 2}},
            ],
            {"verified": True, "operator_approved": True},
        )
        self.assertFalse(result["safety_policy_self_rewrite"])
        self.assertFalse(result["automatic_promotion"])
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            local_model_finetune_collect(
                db,
                enrollment,
                [
                    {"dataset_id": "train1", "success": True, "payload": {"x": 1}},
                    {"dataset_id": "eval1", "success": True, "payload": {"x": 2}},
                ],
                {"verified": True, "operator_approved": True},
                20,
            )
            self.assertFalse(local_model_finetune_snapshot(db, 20)["automatic_promotion"])


class EngineeringBacklogTests(unittest.TestCase):
    def test_proposals_only_no_self_deploy(self):
        with self.assertRaises(ValueError):
            engineering_backlog_enrollment([{"jira_publish": False, "auto_modify_code": True}])
        result = analyze_engineering_opportunities(
            [{"jira_publish": True, "auto_modify_code": False}],
            [
                {"kind": "missing_zyxel_diagnostics", "fingerprint": "z1", "occurrences": 5, "summary": "no rssi"},
                {"kind": "weak_test_coverage", "fingerprint": "t1", "occurrences": 1, "summary": "once"},
            ],
        )
        self.assertEqual(len(result["proposals"]), 1)
        self.assertFalse(result["auto_modify_code"])
        self.assertFalse(result["auto_merge"])
        self.assertFalse(result["auto_deploy"])
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            engineering_backlog_collect(db, [{"jira_publish": False, "auto_modify_code": False}], [
                {"kind": "excessive_ai_costs", "fingerprint": "c1", "occurrences": 3, "summary": "spend"},
            ], 30)
            self.assertFalse(engineering_backlog_snapshot(db, 30)["auto_deploy"])


class InfrastructureEvolutionTests(unittest.TestCase):
    def test_rejects_invented_prices(self):
        enrollment = infrastructure_evolution_enrollment([
            {"area": "local_ai_hardware", "limitation": "no dedicated GPU server yet"},
            {"area": "dns_resilience", "limitation": "pi sd cards"},
        ])
        with self.assertRaises(ValueError):
            plan_evolution(enrollment, [{
                "area": "local_ai_hardware",
                "title": "Buy GPU",
                "expected_benefit": "faster inference",
                "dependencies": ["ups"],
                "operational_risk": "power",
                "installation_requirements": "rack",
                "recovery_impact": "none",
                "estimated_cost": 3000,
            }])
        result = plan_evolution(enrollment, [{
            "area": "dns_resilience",
            "title": "Industrial SD or USB boot",
            "expected_benefit": "fewer dns outages",
            "dependencies": ["dns2"],
            "operational_risk": "low",
            "installation_requirements": "maintenance window",
            "recovery_impact": "dns redundancy preserved",
            "estimated_cost": 40,
            "cost_evidence": {"source": "vendor_quote_2026_03"},
        }])
        self.assertFalse(result["hardware_specs_invented"])
        self.assertFalse(result["purchase_prices_invented"])
        self.assertEqual(result["plans"][0]["estimated_cost"]["invented"], False)
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            infrastructure_evolution_collect(db, enrollment, [{
                "area": "local_ai_hardware",
                "title": "Dedicated inference NUC/GPU",
                "expected_benefit": "local models",
                "dependencies": ["wol"],
                "operational_risk": "medium",
                "installation_requirements": "network drop",
                "recovery_impact": "nuc remains control plane",
            }], 40)
            self.assertFalse(infrastructure_evolution_snapshot(db, 40)["purchase_prices_invented"])
