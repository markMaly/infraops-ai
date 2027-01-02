"""Cross-module runtime tests with no infrastructure/network access."""
import json
import os
import unittest
from unittest.mock import Mock,patch
import test_upgrade_v232 as legacy
from resolver.root_cause import root_cause_candidates,prioritize_due_cases,upstream_wait_seconds
from resolver.infrastructure_knowledge import infrastructure_knowledge,knowledge_prompt_context
from resolver.runbook_learning import runbook_performance
from resolver.adaptive_routing import adaptive_route,adaptive_report_valid
from resolver.topology_inventory import topology_discover
from resolver.topology_graph import topology_graph_snapshot
from resolver.config_drift import config_drift_observe,config_drift_history
from resolver.topology_memory import TopologyMemory

class CrossModuleTests(unittest.TestCase):
    def setUp(self):
        # Reuse setup helpers without inheriting and rerunning all legacy tests.
        self.fixture=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.env=self.fixture.env
        for fn in (root_cause_candidates,prioritize_due_cases,upstream_wait_seconds,infrastructure_knowledge,knowledge_prompt_context,runbook_performance,adaptive_route,adaptive_report_valid,config_drift_history):
            self.env[fn.__name__]=fn
        self.addCleanup(patch.stopall)
        patch.dict(os.environ,{"INFRAOPS_JIRA_ENABLED":"0","INFRAOPS_JIRA_WRITE_ENABLED":"0","INFRAOPS_ALERT_DEVICE_MAP":"{}","INFRAOPS_DEPENDENCIES":"{}"}).start()
    def test_knowledge_context_with_live_topology_and_drift(self):
        f=self.fixture
        f.event(labels={"alertname":"InfraOps Alloy stopped","infraops_action":"start_alloy","instance":"nuc"})
        TopologyMemory(f.db).record("nuc","neighbor","switch","lldp")
        config_drift_observe(f.db,"nuc",{"device":"nuc","latest":[{"file":"b.rsc","sha256":"a"*64},{"file":"a.rsc","sha256":"b"*64}],"comparison":{"changed":True,"added_lines":2,"removed_lines":1}})
        with patch.dict(os.environ,{"INFRAOPS_ALERT_DEVICE_MAP":json.dumps({"nuc":"nuc"})}):
            f.tick()
        prompt=f.ai.call_args.args[0]
        self.assertIn("Unified local evidence",prompt)
        self.assertIn("switch",prompt)
        self.assertIn("configuration_changes",prompt)
        self.assertEqual(f.case()["phase"],"planning")
        f.rpc.assert_not_called()
    def test_jira_publish_deduplicates_and_does_not_replay_uncertain(self):
        f=self.fixture
        f.event()
        f.phase("escalated")
        client=Mock()
        client.search.return_value=[]
        client.create_incident.return_value="OPS-1"
        client.append_episode.side_effect=TimeoutError
        self.env["resolver_jira_client"]=lambda:client
        with patch.dict(os.environ,{"INFRAOPS_JIRA_ENABLED":"1","INFRAOPS_JIRA_WRITE_ENABLED":"1","INFRAOPS_JIRA_ISSUE_TYPE_ID":"10001"}):
            self.env["resolver_jira_publish"]()
            self.env["resolver_jira_publish"]()
        client.create_incident.assert_called_once()
        client.append_episode.assert_called_once()
        client.close_verified_incident.assert_not_called()
        self.assertEqual(f.rows("jira_delivery")[0][2],"uncertain")
    def test_jira_disabled_has_no_side_effect(self):
        f=self.fixture
        f.event()
        f.phase("escalated")
        client=Mock()
        self.env["resolver_jira_client"]=client
        self.env["resolver_jira_publish"]()
        client.assert_not_called()
    def test_legacy_host_lookup_table_does_not_break_topology_snapshot(self):
        import sqlite3
        from resolver.topology_memory import ensure_topology_observation_schema
        db = self.fixture.db
        with sqlite3.connect(db) as conn:
            conn.execute("DROP TABLE IF EXISTS topology_observations")
            conn.execute("CREATE TABLE topology_observations (ip TEXT PRIMARY KEY, observed REAL NOT NULL, evidence TEXT NOT NULL)")
            conn.execute("INSERT INTO topology_observations VALUES ('192.0.2.8', 1, '{}')")
            conn.commit()
        ensure_topology_observation_schema(db)
        graph = topology_graph_snapshot(db)
        self.assertEqual(graph["nodes"], [])
        with sqlite3.connect(db) as conn:
            host = conn.execute("SELECT ip FROM topology_observations").fetchone()
            cols = {row[1] for row in conn.execute("PRAGMA table_info(topology_neighbor_observations)")}
        self.assertEqual(host[0], "192.0.2.8")
        self.assertIn("device", cols)

    def test_topology_collection_to_graph(self):
        def rpc(q):
            rows=[{"identity":"switch","interface":"ether1","mac-address":"AA:BB:CC:DD:EE:FF","discovered-by":"lldp"}] if q["kind"]=="neighbors" else []
            return {"status":"observed","device":q["device"],"kind":q["kind"],"rows":rows}
        topology_discover(self.fixture.db,rpc,["core"])
        graph=topology_graph_snapshot(self.fixture.db)
        self.assertEqual(graph["edges"][0]["confidence"],"single_sided")
        self.assertFalse(graph["dependency_inference"])
