"""Independent recovery-safety scenarios for JARVIS 3.1 and 3.2."""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from resolver.adaptive_recovery import (
    adaptive_identity_from_case,
    adaptive_pre_dispatch_guard,
    adaptive_recovery_migrate,
    adaptive_recovery_open_episode,
    adaptive_stability_due,
)
from resolver.application.use_cases.credential_manager import credential_manager_add, credential_manager_disable
from resolver.application.use_cases.impact_analysis import impact_analysis_root_cause
from resolver.application.use_cases.jira_history import jira_history_sync
from resolver.application.use_cases.operations_workspace import operations_workspace_summary
from resolver.application.use_cases.resolution_execution import resolution_request_begin, resolution_request_verify
from resolver.application.use_cases.resolution_ranking import resolution_ranking_for_incident
from resolver.dependency_intelligence import dependency_graph_load, dependency_graph_persist, dependency_impact, dependency_redundancy
from resolver.domain.recovery.decisions import adaptive_recovery_decide, adaptive_slovak_explanation
from resolver.infrastructure.persistence.recovery_memory import adaptive_recovery_config
from resolver.infrastructure.persistence.workspace_store import workspace_ensure_schema
from resolver.infrastructure.persistence import workspace_store as _workspace_store_bind  # noqa: F401
from resolver.infrastructure.persistence import integration_management_store as _integration_store_bind  # noqa: F401
from tests.test_recovery_runtime_behavior import _observe_bound

NOW = 1_820_100_000.0


def _edge(edge_id, source, target, **extra):
    row = {
        "id": edge_id,
        "source": source,
        "target": target,
        "rel_type": "DEPENDS_ON",
        "direction": "forward",
        "site": "lab",
        "evidence_source": "scenario",
        "discovered": NOW,
        "last_verified": NOW,
        "confidence": "CONFIRMED",
        "verification_status": "verified",
        "conditions": "",
        "criticality": extra.pop("criticality", "required"),
        "group_id": extra.pop("group_id", None),
        "group_op": extra.pop("group_op", None),
    }
    row.update(extra)
    return row


class RecoverySafetyScenarioTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = str(Path(self.tmp.name) / "recovery.db")
        adaptive_recovery_migrate(self.db, NOW)
        workspace_ensure_schema(self.db)
        self._mode = os.environ.get("INFRAOPS_ADAPTIVE_RECOVERY_MODE")
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_MODE"] = "ENFORCED"
        self.addCleanup(lambda: os.environ.__setitem__("INFRAOPS_ADAPTIVE_RECOVERY_MODE", self._mode) if self._mode is not None else os.environ.pop("INFRAOPS_ADAPTIVE_RECOVERY_MODE", None))
        dependency_graph_persist(self.db, {
            "nodes": [
                {"id": "dns", "node_type": "DNS_SERVER", "site": "lab", "label": "dns"},
                {"id": "plex", "node_type": "APPLICATION", "site": "lab", "label": "plex"},
                {"id": "grafana", "node_type": "APPLICATION", "site": "lab", "label": "grafana"},
                {"id": "nas", "node_type": "STORAGE", "site": "lab", "label": "nas"},
                {"id": "docker-host", "node_type": "HOST", "site": "lab", "label": "docker-host"},
                {"id": "web", "node_type": "CONTAINER", "site": "lab", "label": "web"},
                {"id": "api", "node_type": "CONTAINER", "site": "lab", "label": "api"},
                {"id": "starlink", "node_type": "INTERNET_PROVIDER", "site": "lab", "label": "starlink"},
                {"id": "lte", "node_type": "INTERNET_PROVIDER", "site": "lab", "label": "lte"},
                {"id": "app", "node_type": "APPLICATION", "site": "lab", "label": "app"},
            ],
            "edges": [
                _edge("plex-dns", "plex", "dns"),
                _edge("grafana-dns", "grafana", "dns"),
                _edge("plex-nas", "plex", "nas"),
                _edge("web-host", "web", "docker-host"),
                _edge("api-host", "api", "docker-host"),
                _edge("app-star", "app", "starlink", group_id="wan", group_op="ANY_OF", criticality="redundant"),
                _edge("app-lte", "app", "lte", group_id="wan", group_op="ANY_OF", criticality="redundant"),
            ],
        }, NOW)

    def test_scenarios_a_through_o(self):
        graph = dependency_graph_load(self.db, NOW)
        dns = dependency_impact(graph, ["dns"], {"dns": {"status": "unhealthy", "sample_time": NOW}}, NOW)
        affected = set(dns["directly_affected"] + dns["indirectly_affected"])
        self.assertTrue({"plex", "grafana"} <= affected)
        root = impact_analysis_root_cause(
            {"nodes": [{"id": "dns"}, {"id": "plex"}, {"id": "grafana"}], "edges": [{"source": "plex", "target": "dns", "rel_type": "REQUIRES_DNS", "confidence": "CONFIRMED"}, {"source": "grafana", "target": "dns", "rel_type": "REQUIRES_DNS", "confidence": "CONFIRMED"}]},
            ["dns", "plex", "grafana"],
            {"dns": "FAILED", "plex": "FAILED", "grafana": "FAILED"},
        )
        self.assertEqual(root["probable_root_cause"], "dns")
        self.assertTrue(root["avoid_downstream_restarts"])

        nas = dependency_impact(graph, ["nas"], {"nas": {"status": "unhealthy", "sample_time": NOW}}, NOW)
        self.assertIn("plex", nas["directly_affected"] + nas["indirectly_affected"])

        host = dependency_impact(graph, ["docker-host"], {"docker-host": {"status": "unhealthy", "sample_time": NOW}}, NOW)
        self.assertTrue({"web", "api"} <= set(host["directly_affected"] + host["indirectly_affected"]))

        one_wan = dependency_impact(graph, ["starlink"], {"starlink": {"status": "unhealthy", "sample_time": NOW}, "lte": {"status": "healthy", "sample_time": NOW}}, NOW)
        self.assertNotIn("app", one_wan["directly_affected"])
        both_wan = dependency_redundancy(graph, "app", {"starlink": {"status": "unhealthy", "sample_time": NOW}, "lte": {"status": "unhealthy", "sample_time": NOW}}, NOW)
        self.assertNotEqual(both_wan["state"], "SATISFIED")

        os.environ["INFRAOPS_JIRA_ENABLED"] = "1"
        unavailable = jira_history_sync(self.db, None, "OPS", now=NOW)
        self.assertEqual(unavailable["reason"], "jira_unavailable")
        self.assertFalse(unavailable["local_resolving_blocked"])
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute("CREATE TABLE IF NOT EXISTS incidents(id TEXT, event TEXT, state TEXT, created REAL, updated REAL, session TEXT, report TEXT, proposal TEXT)")
            conn.execute(
                "INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?)",
                ("inc-local", json.dumps({"labels": {"alertname": "DNS", "service": "dns", "environment": "lab"}}), "firing", NOW, NOW, "s", None, None),
            )
        summary = operations_workspace_summary(self.db, user_id="alice", environment="lab", now=NOW)
        self.assertTrue(summary)

        from cryptography.fernet import Fernet
        os.environ["INFRAOPS_CREDENTIAL_KEY"] = Fernet.generate_key().decode("ascii")
        credential_manager_add(self.db, {"id": "ssh-np", "display_name": "ssh", "credential_type": "ssh_private_key", "secret_provider": "encrypted_local", "allowed_integrations": ["ssh"]}, actor="alice", role="admin", secret="synthetic", source="cli")
        credential_manager_disable(self.db, "ssh-np", actor="alice", role="admin")
        still_local = operations_workspace_summary(self.db, user_id="alice", environment="lab", now=NOW)
        self.assertTrue(still_local)

        failed = adaptive_recovery_decide({"mode": "ENFORCED", "failed_attempt_blocked": True, "action_id": "restart", "emergency_stop": False}, NOW)
        self.assertEqual(failed["decision"], "SUPPRESS_REPEATED_REPAIR")
        self.assertEqual(failed["authority"], "none")
        self.assertIn("pozastavila", adaptive_slovak_explanation(failed))

        case = {"id": "inc-relapse", "generation": 1, "fingerprint": "fp", "event": json.dumps({"labels": {"site": "lab"}})}
        identity = adaptive_identity_from_case(case, {"kind": "ubuntu", "device": "dns", "unit": "dns"})
        adaptive_recovery_open_episode(self.db, {"incident": "inc-relapse", "generation": 1, "fingerprint": "fp", "dispatch_id": "d1", "verification_result": "independent"}, identity, NOW, NOW)
        with closing(sqlite3.connect(self.db)) as conn:
            windows = dict(conn.execute("SELECT checkpoint, due_at - verified_at FROM adaptive_stability WHERE incident='inc-relapse'").fetchall())
        self.assertAlmostEqual(windows["m5"], 300, delta=1)
        self.assertAlmostEqual(windows["m30"], 1800, delta=1)
        _observe_bound(self.db, "inc-relapse", 1, "m5", {"status": "healthy", "sample_time": NOW + 300, "source": "probe"}, NOW + 300)
        _observe_bound(self.db, "inc-relapse", 1, "m30", {"status": "unhealthy", "sample_time": NOW + 1800, "source": "probe"}, NOW + 1800)
        with closing(sqlite3.connect(self.db)) as conn:
            projection = conn.execute("SELECT projection FROM adaptive_stability WHERE incident='inc-relapse' AND checkpoint='m30'").fetchone()[0]
            memory = conn.execute("SELECT outcome_state FROM adaptive_incident_memory WHERE incident='inc-relapse'").fetchone()[0]
            stored_before = conn.execute("SELECT incident, checkpoint, due_at, projection FROM adaptive_stability WHERE incident='inc-relapse' ORDER BY checkpoint").fetchall()
        self.assertEqual(projection, "relapsed")
        self.assertNotEqual(memory, "VERIFIED_SUCCESS")

        adaptive_recovery_migrate(self.db, NOW + 1801)
        with closing(sqlite3.connect(self.db)) as conn:
            stored_after = conn.execute("SELECT incident, checkpoint, due_at, projection FROM adaptive_stability WHERE incident='inc-relapse' ORDER BY checkpoint").fetchall()
        self.assertEqual(stored_before, stored_after)
        self.assertTrue(adaptive_stability_due(self.db, NOW + 1801) is not None)

        dns_root = impact_analysis_root_cause(
            {"nodes": [{"id": "dns"}, {"id": "nas"}, {"id": "plex"}], "edges": [{"source": "plex", "target": "dns", "confidence": "CONFIRMED"}, {"source": "plex", "target": "nas", "confidence": "CONFIRMED"}]},
            ["dns", "nas"],
            {"dns": "FAILED", "nas": "FAILED", "plex": "FAILED"},
        )
        self.assertIn(dns_root.get("probable_root_cause"), ("dns", "nas", None))
        self.assertNotEqual(dns_root.get("probable_root_cause"), "plex")

        stopped = adaptive_pre_dispatch_guard(self.db, case, {"kind": "ubuntu", "device": "dns", "unit": "dns"}, {"emergency_stop": True, "auto_mode": "full"}, NOW)
        self.assertFalse(stopped["allow"])
        self.assertEqual(stopped["reason"], "emergency_stop")

        resolution_request_begin(self.db, "inc-plan", "req-plan", config={"v": 1})
        credential_manager_add(self.db, {"id": "rot-plan", "display_name": "rot", "credential_type": "api_token", "secret_provider": "encrypted_local"}, actor="alice", role="admin", secret="synthetic", source="cli")
        changed = resolution_request_verify(self.db, "inc-plan", "req-plan", healthy=True, elapsed_seconds=1900, config={"v": 1})
        self.assertEqual(changed["reason"], "credential_changed")

        ranked = resolution_ranking_for_incident(self.db, {"id": "inc-local", "service": "dns", "symptoms": "dns", "history_contradicts_current": True, "dns_healthy": True})
        self.assertFalse(ranked["execution_authorized"])
        self.assertTrue(any(item.get("blocked") or item.get("contradictory_evidence") for item in ranked["candidates"]) or ranked["candidates"] == [])

        rejected = adaptive_recovery_decide({"mode": "ENFORCED", "operator_feedback": "repair_unsuccessful", "emergency_stop": False}, NOW)
        self.assertIn(rejected["decision"], ("DIAGNOSE_FIRST", "ESCALATE_TO_OPERATOR"))
        self.assertEqual(rejected["policy_verdict"], "preserve_restriction" if rejected["decision"] == "ESCALATE_TO_OPERATOR" else rejected["policy_verdict"])
        self.assertNotEqual(rejected["decision"], "REUSE_VERIFIED_RUNBOOK")

        cfg = adaptive_recovery_config({})
        self.assertEqual(cfg["mode"], "DISABLED")
        self.assertEqual(cfg["checkpoint_m5"], 300)
        self.assertEqual(cfg["checkpoint_m30"], 1800)


if __name__ == "__main__":
    unittest.main()
