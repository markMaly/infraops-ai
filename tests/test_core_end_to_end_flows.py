"""End-to-end core scenarios using real resolver transitions and SQLite.

Only the external device/model/Jira transport boundaries are simulated.
"""
import os
import time
import unittest
from unittest.mock import Mock, patch
import test_upgrade_v232 as legacy

class CoreEndToEndFlows(unittest.TestCase):
    def setUp(self):
        self.f=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.env=self.f.env
        self.client=Mock()
        self.client.search.return_value=[]
        self.client.create_incident.return_value="OPS-1"
        self.client.close_verified_incident.return_value="closed"
        self.env["resolver_jira_client"]=lambda:self.client
        p=patch.dict(os.environ,{"INFRAOPS_JIRA_ENABLED":"1","INFRAOPS_JIRA_WRITE_ENABLED":"1","INFRAOPS_JIRA_OPEN_ON_FIRING":"1","INFRAOPS_JIRA_AUTO_CLOSE":"1","INFRAOPS_JIRA_DONE_TRANSITION_ID":"31","INFRAOPS_JIRA_ISSUE_TYPE_ID":"10001"})
        p.start()
        self.addCleanup(p.stop)

    def advance(self,expected):
        self.f.due()
        self.f.tick()
        self.assertEqual(self.f.case()["phase"],expected)

    def writes(self):
        return [c for c in self.f.rpc.call_args_list if c.args[0].get("_ui")=="incident_runbook"]

    def start(self):
        self.f.event()
        self.env["resolver_jira_open"]()
        self.advance("planning")
        self.advance("resolving")

    def publish(self):
        self.env["resolver_jira_publish"]()
        self.env["resolver_jira_close_pending"]()

    def test_verified_repair_from_webhook_to_jira_close(self):
        self.start()
        def stopped(q):
            if q["_ui"]=="runbook_check":
                return {"running":False,"status":"exited","id":"container-1"}
            return {"id":q["incident"],"status":"executed"}
        self.f.rpc.side_effect=stopped
        self.advance("verifying")
        self.assertEqual(len(self.writes()),1)
        self.assertEqual(self.f.rows("resolver_memory"),[])
        # The real dispatch already persisted operation_audit. Do not insert
        # a second audit record through the legacy verification fixture.
        dispatch=self.writes()[0].args[0]["incident"]
        audit={"id":dispatch,"status":"executed","kind":"incident_runbook","request":{"incident":dispatch,"action":"start_alloy","alertname":"InfraOps Alloy stopped"},"before":{"id":"container-1","running":False,"status":"exited"}}
        self.f.rpc.side_effect=lambda q:{"running":True,"id":"container-1"} if q["_ui"]=="runbook_check" else [audit]
        self.f.sample.return_value=(1,time.time()+1)
        self.advance("verification_review")
        self.advance("resolved")
        self.publish()
        self.client.close_verified_incident.assert_not_called()
        self.f.event("resolved")
        self.publish()
        self.publish()
        self.client.create_incident.assert_called_once()
        self.client.append_episode.assert_called_once()
        self.client.close_verified_incident.assert_called_once_with("OPS-1","31")
        self.assertEqual(len(self.writes()),1)
        self.assertEqual(len(self.f.rows("resolver_memory")),1)

    def test_approval_rejected_never_replayed(self):
        self.start()
        dispatch={"id":None}
        def rpc(q):
            if q["_ui"]=="runbook_check":
                return {"running":False,"status":"exited","id":"container-1"}
            if q["_ui"]=="incident_runbook":
                dispatch["id"]=q["incident"]
                return {"id":q["incident"],"status":"pending"}
            return [{"id":dispatch["id"],"status":"rejected"}]
        self.f.rpc.side_effect=rpc
        self.advance("awaiting_approval")
        self.advance("escalated")
        self.publish()
        self.f.event("resolved")
        self.publish()
        self.assertEqual(len(self.writes()),1)
        self.client.append_episode.assert_called_once()
        self.client.close_verified_incident.assert_not_called()
        self.assertEqual(self.f.rows("resolver_memory"),[])

    def test_dispatch_timeout_restart_and_recurrence(self):
        self.start()
        self.f.rpc.side_effect=[{"running":False,"status":"exited","id":"container-1"},TimeoutError()]
        self.advance("escalated")
        self.env["resolver_init"]()
        self.advance("escalated")
        self.publish()
        self.f.event("resolved")
        self.f.event()
        self.assertEqual(self.f.case()["generation"],2)
        self.env["resolver_jira_open"]()
        self.client.create_incident.assert_called_once()
        self.assertEqual(len(self.writes()),1)
        self.assertFalse(self.env["resolver_move"]("alert-1",1,"resolved","stale"))
        self.assertEqual(self.f.case()["phase"],"diagnosing")
        self.assertEqual(self.f.rows("resolver_memory"),[])

    def test_unknown_alert_escalates_without_device_access(self):
        self.f.event(labels={"alertname":"unknown"})
        self.env["resolver_jira_open"]()
        self.advance("planning")
        self.advance("escalated")
        self.publish()
        self.f.rpc.assert_not_called()
        self.client.append_episode.assert_called_once()
        self.client.close_verified_incident.assert_not_called()

    def test_recovery_before_dispatch_never_writes(self):
        self.start()
        self.f.event("resolved")
        self.advance("verifying")
        self.assertEqual(self.writes(),[])
        self.assertEqual(self.f.rows("resolver_memory"),[])
        self.client.close_verified_incident.assert_not_called()
