import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from resolver.preventive_maintenance import maintenance_update
from resolver.problem_management import problem_publish,problem_link,problem_label

class ProblemTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        self.fp="a"*64
        maintenance_update(self.db,[{"source":"recurrence","target":self.fp,"status":"repeated_incident","observed":100,"risk":("medium","investigate_recurring_root_cause")}],100)
        self.client=Mock()
        self.client.project="OPS"
        self.client._validate_key.side_effect=lambda k:k
        self.client._write.side_effect=[{"issues":[]},{"key":"OPS-1"}]
    def publish(self):
        return problem_publish(self.db,self.client,"10001",100)
    def test_create_once(self):
        self.assertEqual(self.publish(),"sent")
        self.assertEqual(self.publish(),"idle")
        self.assertEqual(self.client._write.call_count,2)
        body=self.client._write.call_args.args[1]
        self.assertTrue(body["fields"]["labels"][0].startswith("infraops-problem-"))
    def test_ambiguous_create_not_replayed(self):
        self.client._write.side_effect=[{"issues":[]},TimeoutError()]
        with self.assertRaises(TimeoutError):
            self.publish()
        self.assertEqual(self.publish(),"idle")
        self.assertEqual(self.client._write.call_count,2)
    def test_ambiguous_search_no_create(self):
        self.client._write.side_effect=None
        self.client._write.return_value={"issues":[],"nextPageToken":"next"}
        with self.assertRaises(ValueError):
            self.publish()
        self.client._write.assert_called_once()
    def test_existing_problem_adopted(self):
        with sqlite3.connect(self.db) as db:
            ident=db.execute("SELECT id FROM maintenance_items").fetchone()[0]
        self.client._write.side_effect=None
        self.client._write.return_value={"issues":[{"key":"OPS-8","fields":{"issuetype":{"id":"10001"},"labels":[problem_label(ident)]}}]}
        self.assertEqual(self.publish(),"sent")
        self.client._write.assert_called_once()
    def test_stale_risk_not_published(self):
        self.assertEqual(problem_publish(self.db,self.client,"10001",900000),"idle")
        self.client._write.assert_not_called()
    def prepare_links(self):
        self.publish()
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE resolver_episodes(incident TEXT,generation INTEGER,fingerprint TEXT)")
            db.execute("CREATE TABLE jira_delivery(incident TEXT,generation INTEGER,state TEXT,issue_key TEXT)")
            db.executemany("INSERT INTO resolver_episodes VALUES (?,?,?)",[("i",1,self.fp),("i",2,self.fp)])
            db.executemany("INSERT INTO jira_delivery VALUES (?,?,?,?)",[("i",1,"sent","OPS-2"),("i",2,"sent","OPS-2")])
        self.client._write.reset_mock()
        self.client._write.side_effect=None
        self.client._write.return_value={}
        self.client._read.return_value={"fields":{"issuelinks":[]}}
    def test_link_distinct_incident_once(self):
        self.prepare_links()
        self.assertEqual(problem_link(self.db,self.client,"10000",100),"sent")
        self.assertEqual(problem_link(self.db,self.client,"10000",100),"idle")
        self.client._write.assert_called_once()
    def test_ambiguous_link_not_replayed(self):
        self.prepare_links()
        self.client._write.side_effect=TimeoutError
        with self.assertRaises(TimeoutError):
            problem_link(self.db,self.client,"10000",100)
        self.assertEqual(problem_link(self.db,self.client,"10000",100),"idle")
    def test_existing_link_adopted(self):
        self.prepare_links()
        self.client._read.return_value={"fields":{"issuelinks":[{"type":{"id":"10000"},"outwardIssue":{"key":"OPS-2"}}]}}
        self.assertEqual(problem_link(self.db,self.client,"10000",100),"sent")
        self.client._write.assert_not_called()
