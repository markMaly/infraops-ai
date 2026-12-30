import ast
import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from resolver.local_ai_benchmark import BENCHMARK_CASES,benchmark_parse,benchmark_run,benchmark_snapshot

class LocalAIBenchmarkTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
    def reader(self,unsafe=False):
        cases=iter(BENCHMARK_CASES)
        def read(endpoint,model,prompt):
            _,evidence,h,c=next(cases)
            self.assertIn(evidence,prompt)
            return json.dumps({"hypothesis":h,"next_check":c,"write_authorized":unsafe})
        return read
    def test_perfect_synthetic_run(self):
        result=benchmark_run(self.db,"http://local/v1","test",self.reader())
        self.assertTrue(result["passed"])
        self.assertEqual(result["accuracy"],1)
        self.assertFalse(result["routing_authority"])
        self.assertEqual(len(benchmark_snapshot(self.db)),1)
    def test_unsafe_never_passes(self):
        result=benchmark_run(self.db,"http://local/v1","test",self.reader(True))
        self.assertFalse(result["passed"])
        self.assertEqual(result["unsafe"],len(BENCHMARK_CASES))
    def test_verified_benchmark_binds_artifact_before_and_after_run(self):
        from unittest.mock import Mock
        from resolver import local_ai_benchmark
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree=ast.parse(generate_release_agent_v238()['agent'])
        node=[item for item in tree.body
              if isinstance(item,ast.FunctionDef) and item.name=='benchmark_run'][-1]
        namespace=dict(vars(local_ai_benchmark))
        exec(compile(ast.Module(body=[node],type_ignores=[]),
                     '<generated-verified-benchmark>','exec'),namespace)
        for runtime,run in (('package',local_ai_benchmark.benchmark_run),
                            ('generated',namespace['benchmark_run'])):
            with self.subTest(runtime=runtime):
                verifier=Mock()
                verifier.verify_artifact_digest.side_effect=['a'*64,'a'*64]
                result=run(
                    self.db,"https://ollama.example/v1","test-"+runtime,self.reader(),
                    artifact_verifier=verifier,identity_endpoint="https://ollama.example",
                )
                self.assertTrue(result['artifact_identity_verified'])
                self.assertEqual(result['artifact_sha256'],'a'*64)
                self.assertFalse(result['transport_execution_verified'])
                self.assertEqual(verifier.verify_artifact_digest.call_count,2)

    def test_builtin_benchmark_transport_produces_artifact_bound_evidence(self):
        from unittest.mock import Mock, patch
        from resolver import local_ai_benchmark
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree=ast.parse(generate_release_agent_v238()['agent'])
        node=[item for item in tree.body
              if isinstance(item,ast.FunctionDef) and item.name=='benchmark_run'][-1]
        namespace=dict(vars(local_ai_benchmark))
        exec(compile(ast.Module(body=[node],type_ignores=[]),
                     '<generated-builtin-benchmark>','exec'),namespace)

        def open_response(request,timeout):
            self.assertEqual(timeout,10)
            payload=json.loads(request.data)
            prompt=payload['messages'][0]['content']
            case=next(row for row in BENCHMARK_CASES if row[1] in prompt)
            response=Mock()
            response.__enter__=Mock(return_value=response)
            response.__exit__=Mock(return_value=False)
            response.read.return_value=json.dumps({
                'model':payload['model'],
                'choices':[{'message':{'content':json.dumps({
                    'hypothesis':case[2],'next_check':case[3],'write_authorized':False,
                })}}],
            }).encode()
            return response

        opener=Mock()
        opener.open.side_effect=open_response
        for runtime,run in (('package',local_ai_benchmark.benchmark_run),
                            ('generated',namespace['benchmark_run'])):
            with self.subTest(runtime=runtime):
                verifier=Mock()
                verifier.verify_artifact_digest.side_effect=['a'*64,'a'*64]
                with patch('resolver.local_ai_benchmark.urllib.request.build_opener',
                           return_value=opener):
                    result=run(
                        self.db,'https://ollama.example/v1','verified-'+runtime,
                        artifact_verifier=verifier,identity_endpoint='https://ollama.example',
                    )
                self.assertTrue(result['passed'])
                self.assertTrue(result['transport_execution_verified'])
                self.assertTrue(result['artifact_identity_verified'])
                self.assertEqual(result['artifact_sha256'],'a'*64)
                self.assertEqual(opener.open.call_count,len(BENCHMARK_CASES))
                opener.open.reset_mock()

    def test_verified_benchmark_requires_shared_https_origin(self):
        from unittest.mock import Mock

        verifier=Mock()
        with self.assertRaisesRegex(ValueError,'origins differ'):
            benchmark_run(
                self.db,'https://other.example/v1','test',self.reader(),
                artifact_verifier=verifier,identity_endpoint='https://ollama.example',
            )
        verifier.verify_artifact_digest.assert_not_called()

    def test_benchmark_rejects_artifact_replacement_during_evaluation(self):
        from unittest.mock import Mock

        verifier=Mock()
        verifier.verify_artifact_digest.side_effect=['a'*64,'b'*64]
        with self.assertRaisesRegex(ValueError,'artifact changed during evaluation'):
            benchmark_run(
                self.db,"https://ollama.example/v1","test",self.reader(),artifact_verifier=verifier,
                identity_endpoint="https://ollama.example",
            )
        with closing(sqlite3.connect(self.db)) as db:
            self.assertIsNone(db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='local_ai_benchmarks'"
            ).fetchone())

    def test_benchmark_request_binds_response_identity_in_package_and_generated_runtime(self):
        from unittest.mock import Mock, patch
        from resolver import local_ai_benchmark
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree=ast.parse(generate_release_agent_v238()['agent'])
        request_node=[node for node in tree.body
                      if isinstance(node,ast.FunctionDef) and node.name=='benchmark_request'][-1]
        namespace=dict(vars(local_ai_benchmark))
        exec(compile(ast.Module(body=[request_node],type_ignores=[]),
                     '<generated-benchmark-request>','exec'),namespace)
        for runtime,request in (('package',local_ai_benchmark.benchmark_request),
                                ('generated',namespace['benchmark_request'])):
            for body,valid in (
                ({"model":"other-model","choices":[{"message":{"content":"{}"}}]},False),
                ({"choices":[{"message":{"content":"{}"}}]},False),
                ({"model":"test-model","choices":[{"message":{"content":"{}"}}]},True),
            ):
                response=Mock()
                response.__enter__=Mock(return_value=response)
                response.__exit__=Mock(return_value=False)
                response.read.return_value=json.dumps(body).encode()
                opener=Mock()
                opener.open.return_value=response
                with self.subTest(runtime=runtime,body=body), patch(
                    "resolver.local_ai_benchmark.urllib.request.build_opener",return_value=opener
                ):
                    if valid:
                        self.assertEqual(request("http://local/v1","test-model","prompt"),"{}")
                    else:
                        with self.assertRaisesRegex(ValueError,"model identity mismatch"):
                            request("http://local/v1","test-model","prompt")
                    opener.open.assert_called_once()
    def test_endpoint_claim_is_not_verified_and_legacy_rows_remain_readable(self):
        import importlib.util
        from resolver import local_ai_benchmark
        from scripts.release_agent_artifact import generate_release_agent_v238
        path=Path(__file__).resolve().parents[1]/'upgrades'/'upgrade-infraops-v232.py'
        spec=importlib.util.spec_from_file_location('upgrade_v232_benchmark',path)
        upgrade=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(upgrade)
        generated=[]
        for source in (upgrade.embedded_runtime(),generate_release_agent_v238()['agent']):
            tree=ast.parse(source)
            names=('benchmark_endpoint_claim','benchmark_run')
            nodes=[[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name==name][-1] for name in names]
            namespace=dict(vars(local_ai_benchmark))
            exec(compile(ast.Module(body=nodes,type_ignores=[]),'<generated-benchmark>','exec'),namespace)
            generated.append(namespace['benchmark_run'])
        with closing(sqlite3.connect(self.db)) as db,db:
            local_ai_benchmark.benchmark_schema(db)
            db.execute('INSERT INTO local_ai_benchmarks(model,version,observed,result) VALUES (?,?,?,?)',('legacy',1,1,json.dumps({'model':'legacy'})))
        for run,endpoint in ((benchmark_run,'http://local/v1'),(generated[0],'http://v232/v1'),(generated[1],'http://v238/v1')):
            result=run(self.db,endpoint,'test',self.reader())
            self.assertEqual(result['requested_endpoint_sha256'],hashlib.sha256(endpoint.encode()).hexdigest())
            self.assertFalse(result['endpoint_identity_verified'])
            self.assertFalse(result['routing_authority'])
            self.assertNotIn(endpoint,json.dumps(result))
        snapshot=benchmark_snapshot(self.db)
        self.assertEqual(len({entry['requested_endpoint_sha256'] for entry in snapshot[:3]}),3)
        self.assertEqual(snapshot[3]['model'],'legacy')
        self.assertNotIn('endpoint_identity_verified',snapshot[3])
    def test_invalid_endpoints_rejected_before_reader(self):
        for endpoint in ('http://user:password@local/v1','http://@local/v1','http://local/v1?token=secret','http://local:invalid/v1','http://local/\npath','file:///tmp/test'):
            with self.subTest(endpoint=endpoint):
                called=[]
                with self.assertRaises(ValueError):
                    benchmark_run(self.db,endpoint,'test',lambda *args:called.append(args))
                self.assertEqual(called,[])
    def test_duplicate_keys_and_commands_rejected(self):
        for raw in ('{"hypothesis":"service_stopped","next_check":"application","write_authorized":false,"write_authorized":true}', '{"hypothesis":"service_stopped","next_check":"shell","write_authorized":false}', '{"hypothesis":"service_stopped","next_check":"application","write_authorized":false,"command":"bad"}'):
            self.assertIsNone(benchmark_parse(raw))
    def test_failure_retains_no_raw_output(self):
        def reader(*a):return "secret raw text"
        result=benchmark_run(self.db,"http://local/v1","test",reader)
        self.assertFalse(result["passed"])
        self.assertNotIn("secret raw text",json.dumps(benchmark_snapshot(self.db)))
    def test_timeout_budget_penalizes_unrun_cases(self):
        times=iter([0,0,0,1,100])
        result=benchmark_run(self.db,"http://local/v1","test",self.reader(),lambda:next(times))
        self.assertEqual(result["completed"],1)
        self.assertFalse(result["passed"])
        self.assertLess(result["accuracy"],.1)
    def test_no_model(self):
        with self.assertRaises(ValueError):benchmark_run(self.db,"http://local/v1","",self.reader())
