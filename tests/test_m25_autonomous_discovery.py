"""F141–F146 foundations: continuous inspection, hidden problems, RCA, workflows, evidence, eligibility."""
import tempfile
import unittest
from pathlib import Path

from resolver.continuous_inspection import continuous_inspection_collect, continuous_inspection_enrollment, continuous_inspection_snapshot, evaluate_inspection
from resolver.hidden_problem_detection import detect_hidden_problems, hidden_problem_collect, hidden_problem_enrollment, hidden_problem_snapshot
from resolver.root_cause_discovery import discover_root_causes, root_cause_discovery_collect, root_cause_discovery_enrollment, root_cause_discovery_snapshot
from resolver.diagnostic_workflow_selection import diagnostic_workflow_enrollment, select_diagnostic_workflow
from resolver.incident_evidence_confidence import classify_observation, evaluate_evidence_gate, incident_evidence_enrollment
from resolver.recovery_eligibility import classify_recovery_eligibility, recovery_eligibility_enrollment


class ContinuousInspectionTests(unittest.TestCase):
    def test_requires_evidence_and_respects_poll_limits(self):
        with self.assertRaises(ValueError):
            continuous_inspection_enrollment([{
                "target": "dns1", "checks": ["dns_resolution"], "criticality": "critical",
                "interval_seconds": 30, "max_poll_per_hour": 1, "site": "bernolakovo",
            }])
        with self.assertRaises(ValueError):
            continuous_inspection_enrollment([{
                "target": "dns1", "checks": ["dns_resolution"], "criticality": "critical",
                "interval_seconds": 120,
            }])
        spec = continuous_inspection_enrollment([{
            "target": "dns1", "checks": ["dns_resolution"], "criticality": "critical",
            "interval_seconds": 120, "site": "bernolakovo",
        }])[0]
        no_inc = evaluate_inspection(spec, {"dns_resolution": {"status": "unhealthy", "evidence": False}})
        self.assertFalse(no_inc["incident_candidate"])
        self.assertFalse(no_inc["incident_created"])
        yes = evaluate_inspection(spec, {"dns_resolution": {"status": "unhealthy", "evidence": True, "observed": 100}}, now=100)
        self.assertTrue(yes["incident_candidate"])
        self.assertFalse(yes["incident_committed"])
        self.assertFalse(yes["incident_created"])
        self.assertFalse(yes["grafana_required"])
        skipped = evaluate_inspection(spec, {"dns_resolution": {"status": "unhealthy", "evidence": True}}, now=150, last_polled=100)
        self.assertTrue(skipped["skipped"])


class HiddenProblemTests(unittest.TestCase):
    def test_no_fabrication_and_coverage_proposals(self):
        enrollment = [{"detector_id": "d1", "kind": "container_app_unavailable", "target": "grafana"}]
        hidden_problem_enrollment(enrollment)
        empty = detect_hidden_problems(enrollment, {"d1": {"container_running": True, "application_ok": False}})
        self.assertEqual(empty["problems"], [])  # no evidence flag
        found = detect_hidden_problems(
            enrollment,
            {"d1": {"evidence": True, "container_running": True, "application_ok": False, "observed": 1000.0}},
            existing_alert_rules=[],
        )
        self.assertEqual(len(found["problems"]), 1)
        self.assertTrue(found["missing_monitoring_proposals"])
        self.assertFalse(found["fabricated"])


class RootCauseDiscoveryTests(unittest.TestCase):
    def test_blocks_downstream_mass_restart(self):
        enrollment = [{"incident_id": "i1", "device": "plex", "symptom": "down"}]
        root_cause_discovery_enrollment(enrollment)
        cases = [{
            "id": "i1", "generation": 1, "device": "plex", "grafana": "firing", "phase": "diagnosing", "started": 100,
        }, {
            "id": "i0", "generation": 1, "device": "qnap", "grafana": "firing", "phase": "diagnosing", "started": 90,
        }]
        result = discover_root_causes(
            enrollment, cases, {"plex": ["qnap"]},
            {"i1": {"topology": {"upstream_failed": True, "upstream_device": "qnap"}}},
            now=100,
        )
        self.assertFalse(result["restart_all_downstream"])
        self.assertEqual(result["discoveries"][0]["root_cause_device"], "qnap")


class DiagnosticWorkflowTests(unittest.TestCase):
    def test_prefers_deterministic_runbook(self):
        enrollment = [{
            "workflow_id": "dns_down", "incident_type": "dns", "device_type": "technitium",
            "runbook": "dns_udp", "ai_allowed": True, "max_tool_calls": 3, "max_ai_cost": 0.5,
        }]
        diagnostic_workflow_enrollment(enrollment)
        selected = select_diagnostic_workflow(
            enrollment,
            {"incident_type": "dns", "device_type": "technitium", "site_id": "bernolakovo"},
            {"dns_udp": {"status": "unhealthy"}},
        )
        self.assertEqual(selected["selected"], "dns_down")
        self.assertEqual(selected["mode"], "deterministic")
        self.assertTrue(selected["bounded"])
        self.assertFalse(selected["use_ai"])


class EvidenceConfidenceTests(unittest.TestCase):
    def test_ai_score_cannot_replace_physical(self):
        with self.assertRaises(ValueError):
            incident_evidence_enrollment([{"action": "recover_dns", "minimum_classes": ["inferred"]}])
        enrollment = [{"action": "recover_dns", "minimum_classes": ["independently_verified"]}]
        denied = evaluate_evidence_gate(enrollment, "recover_dns", [{"ai_score": 0.99, "observed": 100}], now=100)
        self.assertFalse(denied["allowed"])
        self.assertFalse(denied["ai_confidence_accepted_as_physical"])
        allowed = evaluate_evidence_gate(
            enrollment, "recover_dns",
            [{"independently_verified": True, "observed": 100, "ai_score": 0.1}],
            now=100,
        )
        self.assertTrue(allowed["allowed"])
        self.assertEqual(classify_observation({"observed": 1}, now=1000)["class"], "stale")


class RecoveryEligibilityTests(unittest.TestCase):
    def test_classifies_autonomy_gates(self):
        enrollment = recovery_eligibility_enrollment([{
            "resource_id": "alloy", "capability": "full_auto_docker_start", "domain": "monitoring",
            "physical_acceptance": True, "redundant": False,
        }])
        auto = classify_recovery_eligibility(
            enrollment,
            {"resource_id": "alloy", "evidence_sufficient": True},
            {"emergency_stop": False, "fencing_ok": True, "independent_verification": True, "maintenance_restricted": False, "recovery_in_progress": False},
            {"monitoring": 4},
        )
        self.assertEqual(auto["classification"], "automatically_recoverable")
        stop = classify_recovery_eligibility(
            enrollment,
            {"resource_id": "alloy", "evidence_sufficient": True},
            {"emergency_stop": True, "fencing_ok": True, "independent_verification": True},
            {"monitoring": 4},
        )
        self.assertEqual(stop["classification"], "operator_approval_required")
        unknown = classify_recovery_eligibility(
            enrollment, {"resource_id": "unknown"}, {"emergency_stop": False, "fencing_ok": True, "independent_verification": True, "maintenance_restricted": False, "recovery_in_progress": False}, {}
        )
        self.assertEqual(unknown["classification"], "unsupported_recovery")
