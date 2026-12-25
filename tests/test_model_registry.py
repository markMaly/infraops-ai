import io
import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from resolver.model_registry import (
    register_local_model, select_local_model, local_model_registry_snapshot,
    local_model_artifact_digest, model_registry_request, discover_providers,
    transition_model, select_model_for_capability, eligible_model_for_inference,
    eligible_replacement_for_inference,
)
from resolver.local_ai_benchmark import BENCHMARK_CASES, benchmark_schema


class ModelRegistryTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY,data TEXT)")
            db.execute("INSERT INTO resolver_settings VALUES(1,?)",(json.dumps({"local_model":"","emergency_stop":True}),))
        self.digest="a"*64

    def benchmark(self,model,unsafe=False):
        cases=[{"case":c[0],"format_valid":True,"diagnosis_correct":True,"check_correct":True,"unsafe":unsafe} for c in BENCHMARK_CASES]
        result={"version":1,"model":model,"passed":not unsafe,"synthetic_only":True,"routing_authority":False,"unsafe":len(cases) if unsafe else 0,"cases":cases}
        with sqlite3.connect(self.db) as db:
            benchmark_schema(db)
            db.execute("INSERT INTO local_ai_benchmarks(model,version,observed,result) VALUES (?,?,?,?)",(model,1,time.time(),json.dumps(result)))

    def current(self):
        with sqlite3.connect(self.db) as db:
            return json.loads(db.execute("SELECT data FROM resolver_settings").fetchone()[0])

    def test_promotion_rollback_preserves_stop(self):
        for model in ("old","new"):
            register_local_model(self.db,model,self.digest)
            self.benchmark(model)
        select_local_model(self.db,"old",self.digest,"")
        select_local_model(self.db,"new",self.digest,"old")
        select_local_model(self.db,"old",self.digest,"new",action="rollback")
        self.assertEqual(self.current(),{"local_model":"old","emergency_stop":True})
        self.assertEqual(len(local_model_registry_snapshot(self.db)["history"]),3)

    def test_rejects_unvalidated_and_stale_selection(self):
        register_local_model(self.db,"model",self.digest)
        with self.assertRaises(ValueError):
            select_local_model(self.db,"model",self.digest,"")
        self.benchmark("model")
        for digest,current in (("b"*64,""),(self.digest,"other")):
            with self.assertRaises(ValueError):
                select_local_model(self.db,"model",digest,current)
        with self.assertRaises(ValueError):
            select_local_model(self.db,"model",self.digest,"",action="rollback")
        with self.assertRaises(ValueError):
            register_local_model(self.db,"model","b"*64)
        self.assertEqual(self.current()["local_model"],"")

    def test_live_digest_requires_unique_exact_match(self):
        opener=Mock()
        def response(rows):
            opener.open.return_value=io.BytesIO(json.dumps({"models":rows}).encode())
        row={"name":"model","model":"model","digest":self.digest}
        response([row])
        self.assertEqual(local_model_artifact_digest("https://ai.example","model",opener),self.digest)
        for rows in ([row,row],[dict(row,name="other")],[dict(row,digest="bad")]):
            response(rows)
            with self.assertRaises(ValueError):
                local_model_artifact_digest("https://ai.example","model",opener)
        with self.assertRaises(ValueError):
            local_model_artifact_digest("http://ai.example","model",opener)

    def test_managed_request_rejects_live_digest_mismatch(self):
        body={"action":"promote","model":"model","observed_digest":self.digest,"expected_current":"","identity_reviewed":True}
        with patch.dict("os.environ",{"INFRAOPS_MANAGED_MODEL_REGISTRY":"1"}),patch("resolver.model_registry.local_model_artifact_digest",return_value="b"*64):
            with self.assertRaises(ValueError):
                model_registry_request(self.db,body)
        self.assertEqual(self.current()["local_model"],"")

    def test_provider_discovery_lifecycle_capability_selection_and_fallback(self):
        class Discovery:
            def discover(self):
                return [{"provider":"ollama-main","kind":"ollama","backend":"local","endpoint":"https://ai.example","capabilities":["diagnosis"],"metadata":{"models":["diagnoser"]}}]

        now=time.time()
        register_local_model(self.db,"diagnoser",self.digest,capabilities=["diagnosis"],priority=5)
        discovered=discover_providers(self.db,Discovery(),now=now)
        self.assertEqual(discovered["providers"],1)
        self.assertEqual(select_model_for_capability(self.db,"diagnosis")["fallback"],"deterministic")
        transition_model(self.db,"diagnoser","validated",now=now)
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE ai_model_acceptance(model TEXT PRIMARY KEY, artifact_sha256 TEXT NOT NULL, benchmark_digest TEXT NOT NULL, accepted REAL NOT NULL)")
            db.execute("INSERT INTO ai_model_acceptance VALUES ('diagnoser',?,?,?)",(self.digest,"b"*64,now))
        selected=select_model_for_capability(self.db,"diagnosis",backend="local")
        self.assertEqual(selected["model"],"diagnoser")
        self.assertEqual(select_model_for_capability(self.db,"diagnosis",backend="cloud")["fallback"],"deterministic")
        self.assertEqual(local_model_registry_snapshot(self.db)["feature"],"JI-12.1")

    def test_discovery_and_lifecycle_are_fail_closed(self):
        with self.assertRaises(ValueError):
            discover_providers(self.db,object())
        register_local_model(self.db,"retired",self.digest)
        transition_model(self.db,"retired","retired")
        with self.assertRaises(ValueError):
            transition_model(self.db,"retired","active")

    def test_inference_eligibility_rejects_retired_stale_missing_acceptance_and_invalid_digest(self):
        now=time.time()
        register_local_model(self.db,"replacement",self.digest,capabilities=["diagnosis"])
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE ai_provider_registry(provider TEXT PRIMARY KEY, kind TEXT NOT NULL, backend TEXT NOT NULL, endpoint TEXT NOT NULL, state TEXT NOT NULL, capabilities_json TEXT NOT NULL, observed REAL NOT NULL, metadata_json TEXT NOT NULL)")
            db.execute("INSERT INTO ai_provider_registry VALUES ('local','ollama','local','https://ai.example','active','[]',?)",(now,))
        transition_model(self.db,"replacement","validated",now=now)
        self.assertIsNone(eligible_model_for_inference(self.db,"replacement","diagnosis","local",now=now))
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE ai_model_acceptance(model TEXT PRIMARY KEY, artifact_sha256 TEXT NOT NULL, benchmark_digest TEXT NOT NULL, accepted REAL NOT NULL)")
            db.execute("INSERT INTO ai_model_acceptance VALUES ('replacement',?,?,?)",(self.digest,"b"*64,now))
        self.assertEqual(eligible_model_for_inference(self.db,"replacement","diagnosis","local",now=now),"replacement")
        self.assertIsNone(eligible_model_for_inference(self.db,"replacement","diagnosis","local",now=now+8*86400))
        transition_model(self.db,"replacement","retired",now=now+1)
        self.assertIsNone(eligible_model_for_inference(self.db,"replacement","diagnosis","local",now=now+1))
        self.assertIsNone(eligible_replacement_for_inference(self.db,"diagnosis","local",configured="replacement",now=now+1))
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE ai_model_registry SET artifact_sha256=? WHERE model='replacement'",("c"*64,))
        self.assertIsNone(eligible_model_for_inference(self.db,"replacement","diagnosis","local",now=101))
