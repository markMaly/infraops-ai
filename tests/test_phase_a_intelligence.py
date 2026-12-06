import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path
from resolver.config_drift import config_drift_classify
from resolver.incident_retrieval import explain_retrieval_decision,record_retrieval_decision
from resolver.infrastructure_knowledge import knowledge_graph_projection
from resolver.learning_quality import failed_attempt_record,failed_attempt_blocks
from resolver.root_cause import root_cause_candidates,storm_parent_links,first_write_deferred_for_storm
from resolver.synthetic_journeys import synthetic_journey_enrollment,evaluate_synthetic_journey
from resolver.topology_graph import topology_graph_at
from resolver.topology_memory import enrolled_infrastructure_observations,TopologyMemory

class PhaseAIntelligenceTests(unittest.TestCase):
    def test_storm_parent_links_do_not_suppress_children(self):
        cases=[
            {"id":"core","device":"core","started":100,"grafana":"firing","phase":"resolving","generation":1},
            {"id":"dns","device":"dns","started":110,"grafana":"firing","phase":"resolving","generation":1},
            {"id":"web","device":"web","started":120,"grafana":"firing","phase":"resolving","generation":1},
        ]
        correlations=root_cause_candidates(cases,{"dns":["core"],"web":["core"]},130)
        links=storm_parent_links(correlations,cases)
        self.assertEqual(links["dns"]["parent_incident"],"core")
        self.assertFalse(links["dns"]["suppress_child"])
        self.assertGreaterEqual(links["dns"]["related_children"],1)
        case={"id":"dns","phase":"resolving","grafana":"firing","started":100,"attempts":0,"operation":None}
        self.assertEqual(first_write_deferred_for_storm(case,links,[{"active_repair":True}],110),30)
        self.assertEqual(first_write_deferred_for_storm(dict(case,attempts=1),links,[{"active_repair":True}],110),0)

    def test_failed_attempt_memory_is_contextual(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            db=str(Path(d)/"db")
            target=hashlib.sha256(b"target").hexdigest()
            enroll=hashlib.sha256(b"enroll").hexdigest()
            other=hashlib.sha256(b"other").hexdigest()
            failed_attempt_record(db,"fp","service_start",target,enroll,"escalated",1000)
            self.assertTrue(failed_attempt_blocks(db,"fp","service_start",target,enroll,1010))
            self.assertFalse(failed_attempt_blocks(db,"fp","service_start",target,other,1010))
            self.assertFalse(failed_attempt_blocks(db,"fp","service_restart",target,enroll,1010))

    def test_synthetic_journey_stops_on_first_failure(self):
        enrollment=synthetic_journey_enrollment([{"name":"dns-path","steps":[{"id":"dns","probe":"dns1"},{"id":"wan","probe":"wan1"}]}])
        def reader(probe,after,now):
            return {"status":"healthy" if probe=="dns1" else "unhealthy","sample_time":now}
        result=evaluate_synthetic_journey("dns-path",enrollment["dns-path"],reader,0,10)
        self.assertEqual(result["status"],"unhealthy")
        self.assertEqual(result["failed_step"],"wan")
        self.assertEqual(result["authority"],"none")

    def test_config_drift_impact_classification(self):
        row=config_drift_classify(2,1,"telnet_enabled")
        self.assertEqual(row["security_impact"],"elevated")
        self.assertEqual(row["authority"],"none")

    def test_knowledge_graph_projection_and_retrieval_explanations(self):
        bag={"outcomes":[{"outcome":"escalated","attempts":1,"observed":100}],"verified_repairs":[],"topology":[{"device":"a","peer":"b","relation":"neighbor","source":"lldp","observed":100}],"configuration_changes":[]}
        graph=knowledge_graph_projection("fp",bag,"a")
        self.assertTrue(any(n["kind"]=="device" for n in graph["nodes"]))
        self.assertEqual(graph["authority"],"none")
        decision=explain_retrieval_decision(None,[{"similarity":0.2}],"rejected_low_similarity")
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            db=str(Path(d)/"db")
            conn=sqlite3.connect(db)
            try:
                record_retrieval_decision(conn,"inc",1,decision,100)
                conn.commit()
                rows=conn.execute("SELECT payload FROM incident_retrieval_decisions").fetchall()
            finally:
                conn.close()
            self.assertEqual(len(rows),1)

    def test_historical_topology_is_not_physically_confirmed(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            db=str(Path(d)/"db")
            conn=sqlite3.connect(db)
            try:
                conn.execute("CREATE TABLE topology_observations(device TEXT,relation TEXT,peer TEXT,source TEXT,observed REAL)")
                conn.execute("INSERT INTO topology_observations VALUES ('sw','neighbor','dns','lldp',90)")
                conn.commit()
            finally:
                conn.close()
            snap=topology_graph_at(db,100,max_age=60)
            self.assertTrue(snap["historical"])
            self.assertFalse(snap["physical_attachment_verified"])
            self.assertEqual(snap["authority"],"none")

    def test_enrolled_infrastructure_observations_are_not_physical(self):
        import json
        import os
        import time
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            db=str(Path(d)/"db")
            os.environ["INFRAOPS_DOCKER_RECOVERY_ENROLLMENT"]=json.dumps([{"device":"nuc","service":"alloy"}])
            try:
                result=enrolled_infrastructure_observations(db,now=time.time())
            finally:
                os.environ.pop("INFRAOPS_DOCKER_RECOVERY_ENROLLMENT",None)
            self.assertFalse(result["physical_attachment_verified"])
            rows=TopologyMemory(db).recent("nuc")
            self.assertTrue(any(r["relation"]=="hosts_container" and r["source"]=="enrollment" for r in rows))

if __name__=="__main__":
    unittest.main()
