import os
import unittest
from unittest.mock import Mock,patch
import test_upgrade_v232 as legacy

class EarlyJiraTests(unittest.TestCase):
    def setUp(self):
        self.fixture=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.env=self.fixture.env
        self.client=Mock()
        self.client.search.return_value=[]
        self.client.create_incident.return_value="OPS-1"
        self.env["resolver_jira_client"]=lambda:self.client
        p=patch.dict(os.environ,{"INFRAOPS_JIRA_ENABLED":"1","INFRAOPS_JIRA_WRITE_ENABLED":"1","INFRAOPS_JIRA_OPEN_ON_FIRING":"1","INFRAOPS_JIRA_ISSUE_TYPE_ID":"10001","INFRAOPS_JIRA_AUTO_CLOSE":"0"})
        p.start()
        self.addCleanup(p.stop)
    def test_open_then_complete_same_ticket(self):
        self.fixture.event()
        self.env["resolver_jira_open"]()
        self.env["resolver_jira_open"]()
        self.client.create_incident.assert_called_once()
        self.fixture.phase("escalated")
        self.env["resolver_jira_publish"]()
        self.client.create_incident.assert_called_once()
        self.assertEqual(self.client.append_episode.call_args.args[0],"OPS-1")
    def test_ambiguous_open_never_creates_second_ticket(self):
        self.fixture.event()
        self.client.create_incident.side_effect=TimeoutError
        self.env["resolver_jira_open"]()
        self.env["resolver_jira_open"]()
        self.fixture.phase("escalated")
        self.env["resolver_jira_publish"]()
        self.client.create_incident.assert_called_once()
        self.client.append_episode.assert_not_called()
    def test_disabled_early_open(self):
        self.fixture.event()
        with patch.dict(os.environ,{"INFRAOPS_JIRA_OPEN_ON_FIRING":"0"}):
            self.env["resolver_jira_open"]()
        self.client.create_incident.assert_not_called()


    def test_late_grafana_recovery_closes_without_replaying_comment(self):
        import sqlite3
        import time
        self.fixture.event()
        self.fixture.phase("resolved")
        with sqlite3.connect(self.fixture.db) as db:
            db.execute("INSERT OR IGNORE INTO resolver_outcomes VALUES ('alert-1',1,'fp-1','verified_repair',1,'operation','verified',?)",(time.time(),))
        self.client.close_verified_incident.return_value="closed"
        with patch.dict(os.environ,{"INFRAOPS_JIRA_AUTO_CLOSE":"1","INFRAOPS_JIRA_DONE_TRANSITION_ID":"31"}):
            self.env["resolver_jira_publish"]()
            self.env["resolver_jira_close_pending"]()
            self.client.close_verified_incident.assert_not_called()
            self.fixture.event("resolved")
            self.env["resolver_jira_publish"]()
            self.env["resolver_jira_close_pending"]()
            self.env["resolver_jira_close_pending"]()
        self.client.append_episode.assert_called_once()
        self.client.create_incident.assert_called_once()
        self.client.close_verified_incident.assert_called_once_with("OPS-1","31")
        self.assertEqual(self.fixture.rows("jira_closure")[0][2],"closed")

    def test_uncertain_late_creation_blocks_later_episodes_and_early_open(self):
        import time
        stamp=time.time()-10
        self.fixture.event(received=stamp)
        self.fixture.phase("escalated")
        self.client.create_incident.side_effect=TimeoutError
        with patch.dict(os.environ,{"INFRAOPS_JIRA_OPEN_ON_FIRING":"0"}):
            self.env["resolver_jira_publish"]()
        self.assertEqual(self.fixture.rows("jira_delivery")[0][2],"uncertain")
        self.fixture.event("resolved",received=stamp+1)
        self.fixture.event(received=stamp+2)
        self.assertEqual(self.fixture.case()["generation"],2)
        self.env["resolver_jira_open"]()
        self.fixture.phase("escalated")
        self.env["resolver_jira_publish"]()
        self.client.create_incident.assert_called_once()
        self.client.append_episode.assert_not_called()
        self.assertEqual(len(self.fixture.rows("jira_delivery")),2)

    def test_uncertain_closure_never_replayed(self):
        import sqlite3
        import time
        self.fixture.event()
        self.fixture.phase("resolved")
        with sqlite3.connect(self.fixture.db) as db:
            db.execute("INSERT OR IGNORE INTO resolver_outcomes VALUES ('alert-1',1,'fp-1','verified_repair',1,'operation','verified',?)",(time.time(),))
        self.fixture.event("resolved")
        self.client.close_verified_incident.side_effect=TimeoutError
        with patch.dict(os.environ,{"INFRAOPS_JIRA_AUTO_CLOSE":"1","INFRAOPS_JIRA_DONE_TRANSITION_ID":"31"}):
            self.env["resolver_jira_publish"]()
            self.env["resolver_jira_close_pending"]()
            self.env["resolver_jira_close_pending"]()
        self.client.close_verified_incident.assert_called_once()
        self.client.append_episode.assert_called_once()
        self.assertEqual(self.fixture.rows("jira_closure")[0][2],"uncertain")


    def test_old_verified_episode_cannot_close_after_newer_escalation(self):
        import sqlite3
        import time
        stamp=time.time()-10
        self.fixture.event(received=stamp)
        self.fixture.phase("resolved")
        with sqlite3.connect(self.fixture.db) as db:
            db.execute("INSERT OR IGNORE INTO resolver_outcomes VALUES ('alert-1',1,'fp-1','verified_repair',1,'operation','verified',?)",(stamp,))
        self.fixture.event("resolved",received=stamp+1)
        self.env["resolver_jira_publish"]()
        self.fixture.event(received=stamp+2)
        self.assertEqual(self.fixture.case()["generation"],2)
        self.fixture.phase("escalated")
        self.fixture.event("resolved",received=stamp+3)
        self.env["resolver_jira_publish"]()
        with patch.dict(os.environ,{"INFRAOPS_JIRA_AUTO_CLOSE":"1","INFRAOPS_JIRA_DONE_TRANSITION_ID":"31"}):
            self.env["resolver_jira_close_pending"]()
        self.client.close_verified_incident.assert_not_called()


    def test_shared_ticket_uncertain_delivery_blocks_closure(self):
        import sqlite3
        import time
        self.fixture.event()
        self.fixture.phase("resolved")
        with sqlite3.connect(self.fixture.db) as db:
            db.execute("INSERT OR IGNORE INTO resolver_outcomes VALUES ('alert-1',1,'fp-1','verified_repair',1,'operation','verified',?)",(time.time(),))
        self.fixture.event("resolved")
        self.env["resolver_jira_publish"]()
        with sqlite3.connect(self.fixture.db) as db:
            db.execute("INSERT INTO jira_delivery VALUES ('other-alert',1,'uncertain','OPS-1',?)",(time.time(),))
        with patch.dict(os.environ,{"INFRAOPS_JIRA_AUTO_CLOSE":"1","INFRAOPS_JIRA_DONE_TRANSITION_ID":"31"}):
            self.env["resolver_jira_close_pending"]()
        self.client.close_verified_incident.assert_not_called()

    def test_historical_delivery_does_not_override_ambiguous_open(self):
        import sqlite3
        import time
        stamp=time.time()-10
        self.fixture.event(received=stamp)
        self.fixture.phase("escalated")
        self.env["resolver_jira_publish"]()
        self.fixture.event("resolved",received=stamp+1)
        self.fixture.event(received=stamp+2)
        self.fixture.phase("escalated")
        with sqlite3.connect(self.fixture.db) as db:
            db.execute("INSERT INTO jira_open_cases VALUES ('fp-1','uncertain',NULL,?)",(time.time(),))
        self.env["resolver_jira_publish"]()
        self.client.append_episode.assert_called_once()
        self.client.create_incident.assert_called_once()


    def test_uncertain_early_open_reconciles_via_search_without_create(self):
        """BUG-253: timed-out open becomes sent when exactly one issue appears."""
        import sqlite3
        import time
        self.fixture.event()
        self.client.create_incident.side_effect = TimeoutError
        self.env["resolver_jira_open"]()
        self.assertEqual(self.fixture.rows("jira_open_cases")[0][1], "uncertain")
        self.client.create_incident.side_effect = None
        self.client.find_early_open = Mock(return_value="OPS-9")
        # Age the claim so reconcile is eligible.
        with sqlite3.connect(self.fixture.db) as db:
            db.execute("UPDATE jira_open_cases SET updated=?", (time.time() - 120,))
        self.env["resolver_jira_open_reconcile"]()
        row = self.fixture.rows("jira_open_cases")[0]
        self.assertEqual(row[1], "sent")
        self.assertEqual(row[2], "OPS-9")
        self.client.create_incident.assert_called_once()
        self.fixture.phase("escalated")
        self.env["resolver_jira_publish"]()
        self.client.append_episode.assert_called_once()
        self.assertEqual(self.client.append_episode.call_args.args[0], "OPS-9")

    def test_early_open_reconcile_empty_search_stays_uncertain(self):
        import sqlite3
        import time
        self.fixture.event()
        self.client.create_incident.side_effect = TimeoutError
        self.env["resolver_jira_open"]()
        self.client.find_early_open = Mock(return_value=False)
        with sqlite3.connect(self.fixture.db) as db:
            db.execute("UPDATE jira_open_cases SET updated=?", (time.time() - 120,))
        self.env["resolver_jira_open_reconcile"]()
        self.assertEqual(self.fixture.rows("jira_open_cases")[0][1], "uncertain")
        self.client.create_incident.assert_called_once()

    def test_find_early_open_ignores_done_ticket(self):
        from resolver.jira_sync import JiraHistory
        client = JiraHistory.__new__(JiraHistory)
        client.project = "OPS"
        client.search = Mock(return_value=[{"key": "OPS-9", "done": True}])
        client._validate_key = lambda key: key
        self.assertFalse(JiraHistory.find_early_open(client, "f" * 64))
        client.search = Mock(return_value=[{"key": "OPS-9", "done": False}])
        self.assertEqual(JiraHistory.find_early_open(client, "f" * 64), "OPS-9")

    def test_early_open_reuses_durable_late_delivery_when_search_is_empty(self):
        import time
        stamp=time.time()-10
        self.fixture.event(received=stamp)
        self.fixture.phase("escalated")
        self.env["resolver_jira_publish"]()
        self.fixture.event("resolved",received=stamp+1)
        self.fixture.event(received=stamp+2)
        self.assertEqual(self.fixture.case()["generation"],2)
        self.env["resolver_jira_open"]()
        self.client.create_incident.assert_called_once()
        self.assertEqual(self.fixture.rows("jira_open_cases")[0][2],"OPS-1")
        self.fixture.phase("escalated")
        self.env["resolver_jira_publish"]()
        self.assertEqual(self.client.append_episode.call_count,2)

    def test_recurrence_after_confirmed_closure_reuses_ticket_and_preserves_episode(self):
        import sqlite3
        import time
        stamp=time.time()-10
        self.fixture.event(received=stamp)
        self.env["resolver_jira_open"]()
        self.fixture.phase("resolved")
        with sqlite3.connect(self.fixture.db) as db:
            db.execute("INSERT OR IGNORE INTO resolver_outcomes VALUES ('alert-1',1,'fp-1','verified_repair',1,'operation','verified',?)",(time.time(),))
        self.fixture.event("resolved",received=stamp+1)
        self.client.close_verified_incident.return_value="closed"
        with patch.dict(os.environ,{"INFRAOPS_JIRA_AUTO_CLOSE":"1","INFRAOPS_JIRA_DONE_TRANSITION_ID":"31"}):
            self.env["resolver_jira_publish"]()
            self.env["resolver_jira_close_pending"]()
            self.client.close_verified_incident.assert_called_once()
            self.fixture.event(received=stamp+2)
            self.env["resolver_jira_open"]()
            self.assertEqual(self.fixture.case()["generation"],2)
            self.assertEqual(self.fixture.case()["phase"],"diagnosing")
            self.fixture.phase("escalated")
            self.env["resolver_jira_publish"]()
            self.env["resolver_jira_close_pending"]()
        self.client.create_incident.assert_called_once()
        self.assertEqual(self.client.append_episode.call_count,2)
        self.assertTrue(all(c.args[0]=="OPS-1" for c in self.client.append_episode.call_args_list))
        self.client.close_verified_incident.assert_called_once()
        self.assertEqual(len(self.fixture.rows("resolver_episodes")),2)

    def test_lost_comment_response_reconciles_without_replay(self):
        import sqlite3,time
        self.fixture.event()
        self.fixture.phase("escalated")
        self.client.append_episode.side_effect=TimeoutError
        self.env["resolver_jira_publish"]()
        row=self.fixture.rows("jira_delivery")[0]
        self.assertEqual(row[2:4],("uncertain","OPS-1"))
        with sqlite3.connect(self.fixture.db) as db:
            db.execute("UPDATE jira_delivery SET updated=?",(time.time()-120,))
        self.client.find_episode.return_value=True
        self.env["resolver_jira_delivery_reconcile"]()
        self.assertEqual(self.fixture.rows("jira_delivery")[0][2],"sent")
        self.env["resolver_jira_publish"]()
        self.client.append_episode.assert_called_once()
        self.client.create_incident.assert_called_once()

    def test_ambiguous_comment_proof_never_marks_sent(self):
        from resolver.jira_sync import JiraHistory
        client=JiraHistory.__new__(JiraHistory)
        client.project="OPS"
        marker="episode-"+"a"*32
        body=client.document(f"InfraOps episode {marker}: resolved; repair attempts: 1.")
        comment={"id":"1","author":{"accountId":"bot"},"updateAuthor":{"accountId":"bot"},"body":body}
        client._read=Mock(side_effect=[{"accountId":"bot"},{"startAt":0,"total":2,"comments":[comment,dict(comment,id="2")]}])
        self.assertFalse(client.find_episode("OPS-1",marker,"resolved",1))
        client._read=Mock(side_effect=[{"accountId":"bot"},{"startAt":0,"total":1,"comments":[comment]}])
        self.assertTrue(client.find_episode("OPS-1",marker,"resolved",1))

    def test_read_only_search_timeout_retries_after_cooldown(self):
        import sqlite3,time
        self.fixture.event()
        self.fixture.phase("escalated")
        self.client.search.side_effect=TimeoutError
        self.env["resolver_jira_publish"]()
        self.assertEqual(self.fixture.rows("jira_delivery")[0][2],"read_retry")
        self.client.create_incident.assert_not_called()
        self.env["resolver_jira_publish"]()
        self.client.search.assert_called_once()
        with sqlite3.connect(self.fixture.db) as db:
            db.execute("UPDATE jira_delivery SET updated=?",(time.time()-120,))
        self.client.search.side_effect=None
        self.env["resolver_jira_publish"]()
        self.assertEqual(self.fixture.rows("jira_delivery")[0][2],"sent")
        self.client.create_incident.assert_called_once()
        self.client.append_episode.assert_called_once()

    def test_revoked_write_during_search_never_creates_ticket(self):
        self.fixture.event()
        self.fixture.phase("escalated")
        def revoke(*args):
            os.environ["INFRAOPS_JIRA_WRITE_ENABLED"]="0"
            return []
        self.client.search.side_effect=revoke
        self.env["resolver_jira_publish"]()
        self.client.create_incident.assert_not_called()
        self.client.append_episode.assert_not_called()

    def test_early_search_revokes_write_permission(self):
        self.fixture.event()
        def search(_):
            os.environ["INFRAOPS_JIRA_WRITE_ENABLED"]="0"
            return []
        self.client.search.side_effect=search
        self.env["resolver_jira_open"]()
        self.client.create_incident.assert_not_called()

    def test_read_retry_keeps_later_episode_waiting(self):
        import time
        import sqlite3
        stamp=time.time()-10
        self.fixture.event(received=stamp)
        self.fixture.phase("escalated")
        self.client.search.side_effect=TimeoutError
        self.env["resolver_jira_publish"]()
        self.assertEqual(self.fixture.rows("jira_delivery")[0][2],"read_retry")
        self.fixture.event("resolved",received=stamp+1)
        self.fixture.event(received=stamp+2)
        self.fixture.phase("escalated")
        self.env["resolver_jira_publish"]()
        self.assertEqual(len(self.fixture.rows("jira_delivery")),1)
        self.client.create_incident.assert_not_called()
        with sqlite3.connect(self.fixture.db) as db:
            db.execute("UPDATE jira_delivery SET updated=?",(time.time()-120,))
        self.client.search.side_effect=None
        self.env["resolver_jira_publish"]()
        self.env["resolver_jira_publish"]()
        self.client.create_incident.assert_called_once()
        self.assertEqual(self.client.append_episode.call_count,2)
