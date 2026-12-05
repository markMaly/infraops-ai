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
        self.assertFalse(query()["terminal_verified"])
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


    def test_backfill_only_matching_current_terminal_generation(self):
        import json
        from resolver.incident_retrieval import incident_retrieval_backfill,retrieval_target_hash
        labels={"alertname":"DNS down","instance":"dns1"}
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE incidents(id TEXT PRIMARY KEY,event TEXT)")
            db.execute("CREATE TABLE resolver_cases(id TEXT PRIMARY KEY,generation INTEGER,fingerprint TEXT)")
            db.execute("CREATE TABLE resolver_episodes(incident TEXT,generation INTEGER,fingerprint TEXT,ended REAL,outcome TEXT)")
            for ident,fp,event_fp,outcome,ended in [
                ("a","old","old","resolved",150),
                ("b","other","wrong","resolved",140),
                ("c","third","third",None,None),
                ("d","fourth","fourth","escalated",130),
            ]:
                db.execute("INSERT INTO incidents VALUES (?,?)",(ident,json.dumps({"id":ident,"fingerprint":event_fp,"labels":labels})))
                db.execute("INSERT INTO resolver_cases VALUES (?,2,?)",(ident,fp))
                db.execute("INSERT INTO resolver_episodes VALUES (?,2,?,?,?)",(ident,fp,ended,outcome))
                db.execute("INSERT INTO resolver_outcomes VALUES (?,2,?,'verified_repair',1,100)",(ident,fp))
            db.execute("INSERT INTO resolver_episodes VALUES ('a',1,'older',90,'resolved')")
            db.execute("INSERT INTO resolver_outcomes VALUES ('a',1,'older','verified_repair',1,80)")
        self.assertEqual(incident_retrieval_backfill(self.db,200,limit=1),{"examined":1,"indexed":1,"skipped":0})
        self.assertEqual(incident_retrieval_backfill(self.db,200),{"examined":2,"indexed":1,"skipped":1})
        self.assertEqual(incident_retrieval_backfill(self.db,200),{"examined":0,"indexed":0,"skipped":0})
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT incident,generation,target_hash FROM incident_retrieval_targets ORDER BY incident").fetchall(),[(i,2,retrieval_target_hash(labels)) for i in ("a","d")])
            self.assertEqual(db.execute("SELECT COUNT(*) FROM resolver_outcomes").fetchone()[0],5)
        rows=retrieve_related_incidents(self.db,labels,"new",200)
        self.assertTrue(rows[0]["same_target"])
    def test_backfill_missing_schema_and_invalid_limit(self):
        from resolver.incident_retrieval import incident_retrieval_backfill
        self.assertEqual(incident_retrieval_backfill(self.db,200),{"examined":0,"indexed":0,"skipped":0})
        with self.assertRaises(ValueError):
            incident_retrieval_backfill(self.db,200,limit=0)


    def test_bulk_retrieval_has_constant_statement_count_and_full_history(self):
        from unittest.mock import patch
        labels={"alertname":"DNS down","instance":"dns1"}
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE resolver_episodes(incident TEXT,generation INTEGER,outcome TEXT)")
            for i in range(1100):
                ident="history-"+str(i)
                record_incident_concepts(db,ident,1,labels)
                db.execute("INSERT INTO resolver_outcomes VALUES (?,1,?,'verified_repair',1,?)",(ident,ident,200+i))
                db.execute("INSERT INTO resolver_episodes VALUES (?,1,'resolved')",(ident,))
            # Contradictory outcome outside the recent 1000 candidate rows.
            db.execute("INSERT INTO resolver_outcomes VALUES ('history-1099',1,'history-1099','escalated',1,1)")
            db.execute("INSERT INTO resolver_outcomes VALUES ('history-1098',1,'history-1098','observed_recovery',1,2)")
        real_connect=sqlite3.connect
        statements=[]
        def traced(*args,**kwargs):
            db=real_connect(*args,**kwargs)
            db.set_trace_callback(statements.append)
            return db
        with patch("resolver.incident_retrieval.sqlite3.connect",side_effect=traced):
            rows=retrieve_related_incidents(self.db,labels,"new",now=1500,limit=10)
        self.assertEqual(len(rows),10)
        self.assertEqual(len(statements),2)
        self.assertTrue(all(r["same_target"] for r in rows))
        self.assertTrue(all(not r["terminal_verified"] for r in rows))
        # Isolate the two contradictory candidates to inspect their classifications.
        with sqlite3.connect(self.db) as db:
            db.execute("DELETE FROM resolver_outcomes WHERE incident NOT IN ('history-1099','history-1098')")
        rows=retrieve_related_incidents(self.db,labels,"new",now=1500)
        self.assertEqual(len(rows),2)
        self.assertTrue(any(r["outcome"]=="escalated" for r in rows))
        self.assertTrue(any(r["conflicting_outcomes"] for r in rows))
        self.assertFalse(any(r["terminal_verified"] for r in rows))


    def test_tunnel_identity_and_legacy_hash(self):
        import hashlib
        import json
        from resolver.incident_retrieval import retrieval_target_hash
        labels={"alertname":"InfraOps Cloudflare tunnel unhealthy","instance":"shared","tunnel_id":"12345678-1234-1234-1234-123456789abc"}
        self.assertNotEqual(retrieval_target_hash(labels),retrieval_target_hash(dict(labels,tunnel_id="22345678-1234-1234-1234-123456789abc")))
        self.assertEqual(retrieval_target_hash(labels),retrieval_target_hash(dict(labels,tunnel_id=labels["tunnel_id"].upper())))
        self.assertIsNone(retrieval_target_hash(dict(labels,tunnel_id="invalid")))
        self.assertIsNone(retrieval_target_hash({k:v for k,v in labels.items() if k!="tunnel_id"}))
        self.record("a","old",{"alertname":"DNS down","instance":"shared"})
        legacy=hashlib.sha256(json.dumps(["shared",{}],sort_keys=True,separators=(",",":")).encode()).hexdigest()
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE incident_retrieval_targets SET target_hash=?",(legacy,))
        self.assertFalse(retrieve_related_incidents(self.db,{"alertname":"DNS down","instance":"shared"},"new",now=200)[0]["same_target"])

    def test_port_and_unit_selectors_distinguish_resources(self):
        from resolver.incident_retrieval import retrieval_target_hash
        for selector in ("device","interface","unit","resource"):
            self.assertNotEqual(retrieval_target_hash({"instance":"shared",selector:"a"}),retrieval_target_hash({"instance":"shared",selector:"b"}))


    def test_acknowledged_independent_proof_required(self):
        import json
        self.record("a","old",{"alertname":"DNS down","instance":"dns1"})
        dispatch="a"*64
        proof={"operation":dispatch,"runbook":"technitium_service_start","kind":"technitium","device":"dns1","independent_health":True}
        with sqlite3.connect(self.db) as db:
            db.execute("ALTER TABLE resolver_outcomes ADD COLUMN operation TEXT")
            db.execute("UPDATE resolver_outcomes SET operation=?",(dispatch,))
            db.execute("CREATE TABLE resolver_episodes(incident TEXT,generation INTEGER,fingerprint TEXT,started REAL,ended REAL,outcome TEXT)")
            db.execute("INSERT INTO resolver_episodes VALUES ('a',1,'old',50,150,'resolved')")
            db.execute("CREATE TABLE resolver_memory(id TEXT,incident TEXT,fingerprint TEXT,runbook TEXT,evidence TEXT,created REAL)")
            db.execute("INSERT INTO resolver_memory VALUES ('a:1','a','old','technitium_service_start',?,90)",(json.dumps(proof),))
            db.execute("CREATE TABLE recovery_reservation_history(incident TEXT,generation INTEGER,dispatch TEXT,target TEXT,state TEXT,observed REAL)")
        query=lambda:retrieve_related_incidents(self.db,{"alertname":"DNS down","instance":"dns1"},"new",now=200)[0]
        self.assertFalse(query()["terminal_verified"])
        with sqlite3.connect(self.db) as db:
            db.execute("INSERT INTO recovery_reservation_history VALUES ('a',1,?,'service:dns1','verified',160)",(dispatch,))
        self.assertTrue(query()["terminal_verified"])
        for bad in (dict(proof,independent_health=False),dict(proof,operation="b"*64),dict(proof,device="dns2"),dict(proof,runbook="wrong")):
            with sqlite3.connect(self.db) as db:
                db.execute("UPDATE resolver_memory SET evidence=?",(json.dumps(bad),))
            self.assertFalse(query()["terminal_verified"])
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE resolver_memory SET evidence='malformed'")
        self.assertFalse(query()["terminal_verified"])
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE resolver_memory SET evidence=?",(json.dumps(proof),))
            db.execute("UPDATE recovery_reservation_history SET observed=140")
        self.assertFalse(query()["terminal_verified"])

    def test_migration_only_provable_legacy_hash(self):
        import json
        from resolver.incident_retrieval import incident_retrieval_backfill,legacy_retrieval_target_hash,retrieval_target_hash
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE incidents(id TEXT PRIMARY KEY,event TEXT)")
            db.execute("CREATE TABLE resolver_cases(id TEXT PRIMARY KEY,generation INTEGER,fingerprint TEXT)")
            db.execute("CREATE TABLE resolver_episodes(incident TEXT,generation INTEGER,fingerprint TEXT,ended REAL,outcome TEXT)")
            for ident,labels in (("a",{"instance":"dns1","alertname":"DNS down"}),("b",{"instance":"dns1","alertname":"DNS down","unit":"dns.service"})):
                record_incident_concepts(db,ident,1,labels)
                db.execute("UPDATE incident_retrieval_targets SET target_hash=? WHERE incident=?",(legacy_retrieval_target_hash(labels),ident))
                db.execute("INSERT INTO incidents VALUES (?,?)",(ident,json.dumps({"id":ident,"fingerprint":ident,"labels":labels})))
                db.execute("INSERT INTO resolver_cases VALUES (?,1,?)",(ident,ident))
                db.execute("INSERT INTO resolver_episodes VALUES (?,1,?,150,'resolved')",(ident,ident))
                db.execute("INSERT INTO resolver_outcomes VALUES (?,1,?,'verified_repair',1,100)",(ident,ident))
        incident_retrieval_backfill(self.db,200)
        incident_retrieval_backfill(self.db,200)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT incident,status FROM incident_identity_migrations ORDER BY incident").fetchall(),[("a","migrated"),("b","unconfirmed")])
            self.assertEqual(db.execute("SELECT target_hash FROM incident_retrieval_targets WHERE incident='a'").fetchone()[0],retrieval_target_hash({"instance":"dns1","alertname":"DNS down"}))


    def test_changed_resource_cannot_contaminate_existing_episode(self):
        from resolver.incident_retrieval import retrieval_target_hash
        original={"instance":"dns1","alertname":"DNS down"}
        with sqlite3.connect(self.db) as db:
            record_incident_concepts(db,"a",1,original)
            record_incident_concepts(db,"a",1,{"instance":"dns2","alertname":"CPU offline"})
            record_incident_concepts(db,"a",1,{"alertname":"storage offline"})
            self.assertEqual(db.execute("SELECT target_hash FROM incident_retrieval_targets").fetchone()[0],retrieval_target_hash(original))
            self.assertEqual([r[0] for r in db.execute("SELECT concept FROM incident_concepts ORDER BY concept")],["dns","unavailable"])
            record_incident_concepts(db,"a",1,dict(original,alertname="DNS latency"))
            self.assertIn(("latency",),db.execute("SELECT concept FROM incident_concepts").fetchall())
