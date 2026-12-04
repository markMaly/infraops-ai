import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from resolver.problem_management import problem_create,problem_label
from resolver.problem_lifecycle import problem_lifecycle_sync,problem_lifecycle_snapshot

class ProblemLifecycleTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        self.id="a"*64
        self.now=20000
        with sqlite3.connect(self.db) as c:
            c.execute("CREATE TABLE maintenance_items(id TEXT,source TEXT,status TEXT,severity TEXT,state TEXT,occurrences INTEGER,last_evidence REAL,last_seen REAL)")
            c.execute("CREATE TABLE jira_problems(id TEXT,state TEXT,issue_key TEXT)")
            c.execute("INSERT INTO maintenance_items VALUES (?,'certificate','expiring','high','open',1,?,?)",(self.id,self.now,self.now))
            c.execute("INSERT INTO jira_problems VALUES (?,'sent','OPS-1')",(self.id,))
        self.client=Mock()
        self.client.project="OPS"
        self.client._validate_key.side_effect=lambda k:k
        self.client._read.return_value={"fields":{"issuetype":{"id":"10002"},"labels":[problem_label(self.id)],"status":{"statusCategory":{"key":"indeterminate"}}}}
        self.client.close_verified_incident.return_value="closed"
    def sync(self,transition=None):
        return problem_lifecycle_sync(self.db,self.client,"10002",transition,self.now)
    def clear(self,source="certificate",status="healthy"):
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE maintenance_items SET source=?,status=?,state='cleared_observed'",(source,status))
    def test_prediction_create(self):
        self.client._write.return_value={"key":"OPS-2"}
        self.assertEqual(problem_create(self.client,self.id,"10002","prediction"),"OPS-2")
    def test_comment_dedup(self):
        self.assertEqual(self.sync(),"sent")
        self.assertEqual(self.sync(),"idle")
        self.client._write.assert_called_once()
    def test_close_only_after_clear_comment(self):
        self.sync("5")
        self.client.close_verified_incident.assert_not_called()
        self.clear()
        self.assertEqual(self.sync("5"),"sent")
        self.assertEqual(self.sync("5"),"sent")
        self.client.close_verified_incident.assert_called_once_with("OPS-1","5")
        self.assertEqual(self.sync("5"),"idle")
    def test_recurrence_not_closed(self):
        self.clear("recurrence","observed_normal")
        self.sync("5")
        self.assertEqual(self.sync("5"),"idle")
        self.client.close_verified_incident.assert_not_called()
    def test_no_close_without_explicit_transition(self):
        self.clear()
        self.sync()
        self.assertEqual(self.sync(),"idle")
        self.client.close_verified_incident.assert_not_called()
    def test_stale_evidence_no_write(self):
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE maintenance_items SET last_evidence=0")
        self.assertEqual(self.sync("5"),"idle")
        self.client._write.assert_not_called()
    def test_remote_identity_mismatch(self):
        self.client._read.return_value={"fields":{"issuetype":{"id":"1"},"labels":[]}}
        with self.assertRaises(ValueError):self.sync()
        self.client._write.assert_not_called()
    def test_ambiguous_comment_never_replayed(self):
        self.client._write.side_effect=TimeoutError
        with self.assertRaises(TimeoutError):self.sync()
        self.clear()
        self.assertEqual(self.sync("5"),"idle")
        self.client._write.assert_called_once()
        self.assertEqual(problem_lifecycle_snapshot(self.db)[0]["state"],"uncertain")
    def test_reopened_risk_comment_not_transition(self):
        self.client._read.return_value["fields"]["status"]["statusCategory"]["key"]="done"
        self.sync("5")
        self.assertIn("review reopening",self.client.document.call_args.args[0])
        self.client.close_verified_incident.assert_not_called()
