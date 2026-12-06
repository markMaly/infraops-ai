"""Replay fixture history through actual ingestion, state transitions and SQLite.

Only external transports are simulated. No live credentials or endpoints.
"""
import json
import os
import time
import unittest
from unittest.mock import Mock,patch
import test_upgrade_v232 as legacy

DATA=json.loads((legacy.ROOT/"tests/fixtures/synthetic_incidents.json").read_text())

class SyntheticIncidentReplay(unittest.TestCase):
    def replay(self,scenario):
        f=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        f.setUp()
        self.addCleanup(f.doCleanups)
        env=f.env
        client=Mock()
        client.search.return_value=[]
        client.create_incident.return_value="OPS-1"
        client.close_verified_incident.return_value="closed"
        env["resolver_jira_client"]=lambda:client
        mode=scenario["transport"]
        writes=[]
        audit=None
        def rpc(q):
            nonlocal audit
            op=q["_ui"]
            if op=="runbook_check":
                return {"running":mode=="executed" and bool(writes),"status":"running" if mode=="executed" and writes else "exited","id":"container-1"}
            if op=="incident_runbook":
                writes.append(q)
                if mode=="timeout":
                    raise TimeoutError("synthetic transport loss")
                if mode=="none":
                    self.fail("Unexpected write for unsupported incident")
                audit={"id":q["incident"],"status":"executed" if mode=="executed" else "rejected","kind":"incident_runbook","request":{"incident":q["incident"],"action":"start_alloy","alertname":"InfraOps Alloy stopped"},"before":{"id":"container-1","running":False,"status":"exited"}}
                return {"id":q["incident"],"status":"executed" if mode=="executed" else "pending"}
            if op=="list":
                return [audit] if audit else []
            self.fail("Unexpected RPC: "+op)
        f.rpc.side_effect=rpc
        f.ai.return_value="Synthetic diagnostic evidence; follow enrolled runbook only."
        stamp=time.time()-10
        with patch.dict(os.environ,{"INFRAOPS_JIRA_ENABLED":"1","INFRAOPS_JIRA_WRITE_ENABLED":"1","INFRAOPS_JIRA_OPEN_ON_FIRING":"1","INFRAOPS_JIRA_AUTO_CLOSE":"1","INFRAOPS_JIRA_DONE_TRANSITION_ID":"31","INFRAOPS_JIRA_ISSUE_TYPE_ID":"10001"}),patch("socket.socket.connect",side_effect=AssertionError("Live network prohibited")):
            f.event(labels=scenario["labels"],received=stamp)
            f.event(ident="duplicate",labels=scenario["labels"],received=stamp+1)
            env["resolver_jira_open"]()
            for expected in scenario["expected"]:
                f.sample.return_value=(int(mode=="executed" and bool(writes)),time.time()+1)
                f.due()
                f.tick()
                self.assertEqual(f.case()["phase"],expected,f.case()["detail"])
            f.event("resolved",labels=scenario["labels"],received=stamp+2)
            for _ in range(2):
                env["resolver_jira_publish"]()
                env["resolver_jira_close_pending"]()
            self.assertEqual(len(writes),scenario["writes"])
            self.assertEqual(len(f.rows("resolver_memory")),scenario["memory"])
            self.assertEqual(client.close_verified_incident.call_count,scenario["jira_close"])
            client.create_incident.assert_called_once()
            client.append_episode.assert_called_once()
            self.assertEqual(len(f.rows("resolver_episodes")),1)
            with legacy.connect(f.db) as db:
                self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0],"ok")

    def test_synthetic_history(self):
        self.assertIs(DATA["synthetic"],True)
        self.assertEqual(DATA["schema"],1)
        for scenario in DATA["scenarios"]:
            with self.subTest(scenario=scenario["id"]):
                self.replay(scenario)
