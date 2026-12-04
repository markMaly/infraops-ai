import sqlite3
import tempfile
import unittest
from pathlib import Path
from resolver.incident_retrieval import symptom_concepts,record_incident_concepts,retrieve_related_incidents

class RetrievalTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE resolver_outcomes(incident TEXT,generation INTEGER,fingerprint TEXT,outcome TEXT,attempts INTEGER,created REAL)")
    def record(self,ident,fp,labels,outcome="verified_repair",stamp=100):
        with sqlite3.connect(self.db) as db:
            record_incident_concepts(db,ident,1,labels)
            db.execute("INSERT INTO resolver_outcomes VALUES (?,1,?,?,1,?)",(ident,fp,outcome,stamp))
    def test_curated_vocab_ignores_sensitive_fields(self):
        self.assertEqual(symptom_concepts({"alertname":"DNS_offline","password":"storage","annotations":"cpu"}),["dns","unavailable"])
        self.assertEqual(symptom_concepts(None),[])
    def test_similar_fingerprints_and_generic_noise(self):
        self.record("a","old",{"alertname":"Technitium unreachable"})
        self.record("b","other",{"alertname":"CPU offline"})
        self.record("c","current",{"alertname":"DNS down"})
        result=retrieve_related_incidents(self.db,{"alertname":"DNS down"},"current",now=200)
        self.assertEqual(len(result),1)
        self.assertEqual(result[0]["similarity"],1)
        self.assertEqual(result[0]["authority"],"none")
        self.assertNotIn("incident",result[0])
    def test_ambiguity_overrides_verified(self):
        self.record("a","old",{"alertname":"DNS down"})
        self.record("a","old",{"alertname":"DNS down"},"escalated",110)
        self.assertEqual(retrieve_related_incidents(self.db,{"alertname":"DNS offline"},"new",now=200)[0]["outcome"],"escalated")
    def test_missing_index_and_old_outcomes(self):
        self.assertEqual(retrieve_related_incidents(self.db,{"alertname":"DNS down"},"new",now=100),[])
        self.record("a","old",{"alertname":"DNS down"},stamp=1)
        self.assertEqual(retrieve_related_incidents(self.db,{"alertname":"DNS down"},"new",now=91*86400),[])
    def test_rank_and_bounded_result(self):
        self.record("a","a",{"alertname":"DNS offline CPU"})
        self.record("b","b",{"alertname":"DNS stopped"})
        result=retrieve_related_incidents(self.db,{"alertname":"DNS unavailable"},"new",now=200,limit=1)
        self.assertEqual(result[0]["similarity"],1)
        with self.assertRaises(ValueError):
            retrieve_related_incidents(self.db,{"alertname":"DNS unavailable"},"new",now=200,limit=100)

    def test_exact_target_ranks_first_without_exposing_identity(self):
        self.record("a","old",{"alertname":"DNS down CPU","instance":"dns1"})
        self.record("b","other",{"alertname":"DNS down","instance":"dns2"})
        rows=retrieve_related_incidents(self.db,{"alertname":"DNS down","instance":"dns1"},"new",now=200)
        self.assertTrue(rows[0]["same_target"])
        self.assertFalse(rows[1]["same_target"])
        self.assertNotIn("dns1",str(rows))
        self.assertFalse(rows[0]["terminal_verified"])
    def test_terminal_failure_and_conflicting_outcomes(self):
        self.record("a","old",{"alertname":"DNS down"})
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE resolver_episodes(incident TEXT,generation INTEGER,outcome TEXT)")
            db.execute("INSERT INTO resolver_episodes VALUES ('a',1,'resolved')")
        query=lambda:retrieve_related_incidents(self.db,{"alertname":"DNS down"},"new",now=200)[0]
        self.assertTrue(query()["terminal_verified"])
        self.record("a","old",{"alertname":"DNS down"},"observed_recovery",110)
        self.assertTrue(query()["conflicting_outcomes"])
        self.assertFalse(query()["terminal_verified"])
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE resolver_episodes SET outcome='superseded'")
        self.assertEqual(query()["outcome"],"escalated")
    def test_resource_selector_prevents_false_target_match(self):
        self.record("a","old",{"alertname":"DNS down","instance":"host","service":"dns1"})
        rows=retrieve_related_incidents(self.db,{"alertname":"DNS down","instance":"host","service":"dns2"},"new",now=200)
        self.assertFalse(rows[0]["same_target"])
