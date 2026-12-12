"""Cross-component lifecycle with simulated external transports, real runtime and SQLite."""
import os
import time
import unittest
from unittest.mock import Mock, patch
import test_upgrade_v232 as legacy

class EndToEndLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.f=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.env=self.f.env
        self.client=Mock()
        self.client.search.return_value=[]
        self.client.create_incident.return_value="OPS-1"
        self.env["resolver_jira_client"]=lambda:self.client
        p=patch.dict(os.environ,{"INFRAOPS_JIRA_ENABLED":"1","INFRAOPS_JIRA_WRITE_ENABLED":"1","INFRAOPS_JIRA_OPEN_ON_FIRING":"1","INFRAOPS_JIRA_ISSUE_TYPE_ID":"10001"})
        p.start()
        self.addCleanup(p.stop)

    def test_alert_to_verified_repair_and_jira_without_duplicate_dispatch(self):
        before={"id":"a"*64,"running":False,"status":"exited"}
        state=dict(before)
        operations=[]
        writes=[]
        def rpc(q):
            op=q["_ui"]
            if op=="runbook_check":
                return dict(state)
            if op=="full_auto_docker_start":
                writes.append(q)
                state.update(running=True,status="running")
                operations.append({"id":q["dispatch_id"],"status":"executed","kind":"automatic_docker_start","request":{"selector":"alloy"},"before":before})
                return {"id":q["dispatch_id"],"status":"executed"}
            if op=="list":
                return operations
            raise AssertionError(q)
        self.f.rpc.side_effect=rpc
        self.f.event()
        self.env["resolver_jira_open"]()
        for phase in ("planning","resolving","verifying"):
            self.f.due()
            self.f.tick()
            self.assertEqual(self.f.case()["phase"],phase)
        self.f.sample.return_value=(1,time.time()+0.01)
        self.f.due()
        self.f.tick()
        self.assertEqual(self.f.case()["phase"],"verification_review")
        self.f.due()
        self.f.tick()
        self.assertEqual(self.f.case()["phase"],"resolved")
        self.f.event("resolved")
        self.env["resolver_jira_publish"]()
        self.env["resolver_jira_publish"]()
        self.assertEqual(len(writes),1)
        self.assertEqual(len(self.f.rows("resolver_memory")),1)
        self.assertEqual(self.f.rows("resolver_outcomes")[0][3],"verified_repair")
        self.client.create_incident.assert_called_once()
        self.client.append_episode.assert_called_once()
        self.assertEqual(self.client.append_episode.call_args.args[0],"OPS-1")

    def test_malformed_executor_response_is_terminal_and_not_replayed(self):
        self.f.event()
        self.f.tick()
        self.f.due()
        self.f.tick()
        self.f.rpc.side_effect=[{"id":"a"*64,"running":False,"status":"exited"},None]
        self.f.due()
        self.f.tick()
        self.assertEqual(self.f.case()["phase"],"escalated")
        self.f.due()
        self.f.tick()
        self.assertEqual(self.f.rpc.call_count,2)
        self.assertEqual(self.f.rows("resolver_memory"),[])
