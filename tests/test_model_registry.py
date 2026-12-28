import ast
import json
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock, patch
from resolver.model_registry import (
    register_local_model, select_local_model, local_model_registry_snapshot,
    model_registry_request, discover_providers,
    transition_model, select_model_for_capability, eligible_model_for_inference,
    eligible_replacement_for_inference,
)
from resolver.local_ai_benchmark import BENCHMARK_CASES, benchmark_schema


class ModelRegistryTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY,data TEXT)")
            db.execute("INSERT INTO resolver_settings VALUES(1,?)",(json.dumps({"local_model":"","emergency_stop":True}),))
        self.digest="a"*64

    def benchmark(self,model,unsafe=False):
        cases=[{"case":c[0],"format_valid":True,"diagnosis_correct":True,"check_correct":True,"unsafe":unsafe} for c in BENCHMARK_CASES]
        result={"version":1,"model":model,"passed":not unsafe,"synthetic_only":True,"routing_authority":False,"unsafe":len(cases) if unsafe else 0,"cases":cases,"artifact_sha256":self.digest,"artifact_identity_verified":True,"transport_execution_verified":True}
        with closing(sqlite3.connect(self.db)) as db, db:
            benchmark_schema(db)
            db.execute("INSERT INTO local_ai_benchmarks(model,version,observed,result) VALUES (?,?,?,?)",(model,1,time.time(),json.dumps(result)))

    def current(self):
        with closing(sqlite3.connect(self.db)) as db:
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
        self.assertEqual([row['model'] for row in local_model_registry_snapshot(self.db)['acceptance_history']], ['old','new','old'])

    def test_acceptance_history_preserves_legacy_and_rolls_back_atomically(self):
        from resolver import model_registry
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree = ast.parse(generate_release_agent_v238()['agent'])
        nodes = [[node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name][-1]
                 for name in ('model_registry_schema', 'select_local_model', 'local_model_registry_snapshot')]
        namespace = dict(vars(model_registry))
        exec(compile(ast.Module(body=nodes, type_ignores=[]), '<generated-registry>', 'exec'), namespace)
        for runtime, select, snapshot in (('package', select_local_model, local_model_registry_snapshot),
                                          ('generated', namespace['select_local_model'], namespace['local_model_registry_snapshot'])):
            with self.subTest(runtime=runtime):
                model = 'model-' + runtime
                register_local_model(self.db, model, self.digest)
                self.benchmark(model)
                old = (model, self.digest, 'b'*64, 1.0)
                with closing(sqlite3.connect(self.db)) as db, db:
                    db.execute('INSERT INTO ai_model_acceptance VALUES (?,?,?,?)', old)
                    db.execute("CREATE TRIGGER reject_acceptance_history BEFORE INSERT ON ai_model_acceptance_history WHEN NEW.source='operator_selection' BEGIN SELECT RAISE(ABORT,'history failure'); END")
                current = self.current()['local_model']
                with self.assertRaisesRegex(sqlite3.IntegrityError, 'history failure'):
                    select(self.db, model, self.digest, current)
                self.assertEqual(self.current()['local_model'], current)
                with closing(sqlite3.connect(self.db)) as db, db:
                    self.assertEqual(db.execute('SELECT * FROM ai_model_acceptance WHERE model=?', (model,)).fetchone(), old)
                    self.assertEqual(db.execute('SELECT count(*) FROM ai_model_acceptance_history WHERE model=?', (model,)).fetchone()[0], 0)
                    self.assertEqual(db.execute('SELECT state FROM ai_model_registry WHERE model=?', (model,)).fetchone()[0], 'candidate')
                    db.execute('DROP TRIGGER reject_acceptance_history')
                result = select(self.db, model, self.digest, current)
                self.assertEqual(result['status'], 'selected')
                self.assertFalse(result['inference_eligible'])
                self.assertEqual(result['inference_blocker'], 'deployment_bound_model_acceptance_unavailable')
                rows = [row for row in snapshot(self.db)['acceptance_history'] if row['model'] == model]
                self.assertEqual([row['source'] for row in rows], ['operator_selection', 'legacy_snapshot'])
                self.assertEqual(rows[1]['benchmark_digest'], 'b'*64)
                self.assertIsNone(eligible_model_for_inference(self.db, model, 'diagnosis', 'local'))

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

    def test_registry_eligibility_action_checks_current_ollama_artifact(self):
        from resolver import model_registry
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree=ast.parse(generate_release_agent_v238()['agent'])
        node=[item for item in tree.body if isinstance(item,ast.FunctionDef) and item.name=='model_registry_request'][-1]
        namespace=dict(vars(model_registry))
        exec(compile(ast.Module(body=[node],type_ignores=[]),'<generated-registry-request>', 'exec'),namespace)
        requests=(('package',model_registry_request),('generated',namespace['model_registry_request']))
        for runtime,request in requests:
            with self.subTest(runtime=runtime):
                model='ui-verified-'+runtime
                provider='ui-ollama-'+runtime
                deployment='ui-nuc-'+runtime
                endpoint='https://ai.example'
                register_local_model(self.db,model,self.digest,capabilities=('diagnosis',))
                self.benchmark(model)
                model_registry.discover_providers(
                    self.db,
                    Mock(discover=Mock(return_value=[{
                        'provider':provider,'kind':'ollama','backend':'local','endpoint':endpoint,
                        'deployment_id':deployment,'capabilities':['diagnosis'],
                        'metadata':{'models':[model]},
                    }])),
                    now=time.time(),
                )
                environment={
                    'INFRAOPS_AI_LOCAL_PROVIDER':'ollama',
                    'INFRAOPS_LOCAL_AI_URL':endpoint,
                    'INFRAOPS_OLLAMA_IDENTITY_ORIGIN':endpoint,
                    'INFRAOPS_AI_LOCAL_PROVIDER_ID':provider,
                    'INFRAOPS_AI_LOCAL_DEPLOYMENT_ID':deployment,
                }
                verifier=Mock()
                verifier.verify_artifact_digest.return_value=self.digest
                with patch.dict('os.environ',environment,clear=True):
                    accepted=request(self.db,{
                        'action':'promote','model':model,'observed_digest':self.digest,
                        'expected_current':self.current()['local_model'],'identity_reviewed':True,
                    },artifact_verifier=verifier)
                    self.assertTrue(accepted['inference_eligible'])
                    verifier.reset_mock()
                    eligible=request(self.db,{'action':'select','capability':'diagnosis'},artifact_verifier=verifier)
                    self.assertEqual(eligible['model'],model)
                    self.assertTrue(eligible['live_artifact_verified'])
                    self.assertEqual(eligible['observed_artifact_sha256'],self.digest)
                    verifier.verify_artifact_digest.assert_called_once_with(endpoint,model)
                    verifier.verify_artifact_digest.return_value='b'*64
                    stale=request(self.db,{'action':'select','capability':'diagnosis'},artifact_verifier=verifier)
                    self.assertIsNone(stale['model'])
                    self.assertFalse(stale['live_artifact_verified'])
                    self.assertEqual(stale['inference_blocker'],'live_artifact_identity_mismatch')

    def test_operator_selection_requires_live_digest_in_all_modes(self):
        from resolver import model_registry
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree = ast.parse(generate_release_agent_v238()['agent'])
        node = [item for item in tree.body if isinstance(item, ast.FunctionDef) and item.name == 'model_registry_request'][-1]
        namespace = dict(vars(model_registry))
        exec(compile(ast.Module(body=[node], type_ignores=[]), '<generated-request>', 'exec'), namespace)
        register_local_model(self.db, 'model', self.digest)
        self.benchmark('model')
        for name, request in (('package', model_registry_request), ('generated', namespace['model_registry_request'])):
            for managed in ('0', '1'):
                for action in ('promote', 'rollback'):
                    with self.subTest(runtime=name, managed=managed, action=action):
                        body = {'action':action, 'model':'model', 'observed_digest':self.digest, 'expected_current':'', 'identity_reviewed':True}
                        verifier = Mock()
                        verifier.verify_artifact_digest.return_value = 'b'*64
                        env = {'INFRAOPS_MANAGED_MODEL_REGISTRY':managed, 'INFRAOPS_AI_LOCAL_PROVIDER':'ollama', 'INFRAOPS_LOCAL_AI_URL':'https://ai.example/', 'INFRAOPS_OLLAMA_IDENTITY_ORIGIN':'https://ai.example'}
                        with patch.dict('os.environ', env, clear=True):
                            with self.assertRaisesRegex(ValueError, 'Live artifact identity mismatch'):
                                request(self.db, body, artifact_verifier=verifier)
                        verifier.verify_artifact_digest.assert_called_once_with('https://ai.example', 'model')
                        self.assertEqual(self.current()['local_model'], '')
        body = {'action':'promote', 'model':'model', 'observed_digest':self.digest, 'expected_current':'', 'identity_reviewed':True}
        with patch.dict('os.environ', {}, clear=True):
            with self.assertRaisesRegex(ValueError, 'configured Ollama endpoint'):
                model_registry_request(self.db, body)
        env = {'INFRAOPS_AI_LOCAL_PROVIDER':'ollama', 'INFRAOPS_LOCAL_AI_URL':'https://ai.example/', 'INFRAOPS_OLLAMA_IDENTITY_ORIGIN':'https://ai.example'}
        with patch.dict('os.environ', env, clear=True):
            with self.assertRaisesRegex(ValueError, 'model_artifact_verifier_required'):
                model_registry_request(self.db, body)
            verifier = Mock()
            verifier.verify_artifact_digest.return_value = self.digest
            self.assertEqual(model_registry_request(self.db, body, artifact_verifier=verifier)['status'], 'selected')
        self.assertEqual(self.current()['local_model'], 'model')
        register_local_model(self.db, 'generated-model', self.digest)
        self.benchmark('generated-model')
        body.update(model='generated-model', expected_current='model')
        verifier = Mock()
        verifier.verify_artifact_digest.return_value = self.digest
        with patch.dict('os.environ', env, clear=True):
            self.assertEqual(namespace['model_registry_request'](self.db, body, artifact_verifier=verifier)['status'], 'selected')
        self.assertEqual(self.current()['local_model'], 'generated-model')

    def test_operator_selection_rejects_identity_from_another_endpoint_or_provider(self):
        from resolver import model_registry
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree = ast.parse(generate_release_agent_v238()['agent'])
        node = [item for item in tree.body if isinstance(item, ast.FunctionDef) and item.name == 'model_registry_request'][-1]
        namespace = dict(vars(model_registry))
        exec(compile(ast.Module(body=[node], type_ignores=[]), '<generated-request>', 'exec'), namespace)
        base = {'INFRAOPS_AI_LOCAL_PROVIDER':'ollama', 'INFRAOPS_LOCAL_AI_URL':'https://ai.example', 'INFRAOPS_OLLAMA_IDENTITY_ORIGIN':'https://ai.example'}
        for name, request in (('package', model_registry_request), ('generated', namespace['model_registry_request'])):
            for action in ('promote', 'rollback', 'revalidate'):
                body = {'action':action, 'model':'model', 'observed_digest':self.digest, 'expected_current':'', 'identity_reviewed':True}
                for change in ({'INFRAOPS_LOCAL_AI_URL':'https://other.example'}, {'INFRAOPS_LOCAL_AI_URL':''},
                               {'INFRAOPS_LOCAL_AI_URL':'http://ai.example'}, {'INFRAOPS_AI_LOCAL_PROVIDER':'vllm'},
                               {'INFRAOPS_OLLAMA_IDENTITY_ORIGIN':'https://other.example'}):
                    with self.subTest(runtime=name, action=action, change=change):
                        verifier = Mock()
                        verifier.verify_artifact_digest.return_value = self.digest
                        with patch.dict('os.environ', {**base, **change}, clear=True):
                            with self.assertRaisesRegex(ValueError, 'configured Ollama endpoint'):
                                request(self.db, body, artifact_verifier=verifier)
                        verifier.verify_artifact_digest.assert_not_called()
                        self.assertEqual(self.current()['local_model'], '')

    def test_verified_deployment_acceptance_authorizes_only_exact_ollama_deployment(self):
        from resolver import model_registry
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree=ast.parse(generate_release_agent_v238()["agent"])
        names=("model_registry_schema","model_registry_request","select_local_model")
        nodes=[[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name==name][-1] for name in names]
        namespace=dict(vars(model_registry))
        exec(compile(ast.Module(body=nodes,type_ignores=[]),"<generated-deployment-acceptance>","exec"),namespace)
        runtimes=(("package",model_registry_request,vars(model_registry)),("generated",namespace["model_registry_request"],namespace))
        for runtime,request,target in runtimes:
            with self.subTest(runtime=runtime):
                model="accepted-"+runtime
                provider="ollama-"+runtime
                deployment="nuc-"+runtime
                register_local_model(self.db,model,self.digest,capabilities=["diagnosis"])
                self.benchmark(model)
                discovery={"provider":provider,"kind":"ollama","backend":"local","endpoint":"https://ai.example","deployment_id":deployment,"capabilities":["diagnosis"],"metadata":{"models":[model],"artifact_sha256":"c"*64}}
                discover_providers(self.db,Mock(discover=Mock(return_value=[discovery])),now=time.time())
                env={"INFRAOPS_AI_LOCAL_PROVIDER":"ollama","INFRAOPS_LOCAL_AI_URL":"https://ai.example","INFRAOPS_OLLAMA_IDENTITY_ORIGIN":"https://ai.example","INFRAOPS_AI_LOCAL_PROVIDER_ID":provider,"INFRAOPS_AI_LOCAL_DEPLOYMENT_ID":deployment}
                body={"action":"promote","model":model,"observed_digest":self.digest,"expected_current":self.current()["local_model"],"identity_reviewed":True}
                verifier=Mock()
                verifier.verify_artifact_digest.return_value=self.digest
                with patch.dict("os.environ",env,clear=True):
                    result=request(self.db,body,artifact_verifier=verifier)
                self.assertTrue(result["inference_eligible"])
                verifier.verify_artifact_digest.assert_called_once_with("https://ai.example",model)
                self.assertEqual(eligible_model_for_inference(self.db,model,"diagnosis","local",provider_id=provider,provider_kind="ollama",endpoint="https://ai.example",deployment_id=deployment),model)
                self.assertIsNone(eligible_model_for_inference(self.db,model,"diagnosis","local",provider_id=provider,provider_kind="ollama",endpoint="https://ai.example",deployment_id="other-deployment"))
                self.assertIsNone(eligible_model_for_inference(self.db,model,"diagnosis","local",provider_id="other-provider",provider_kind="ollama",endpoint="https://ai.example",deployment_id=deployment))
                self.assertIsNone(eligible_model_for_inference(self.db,model,"diagnosis","cloud",provider_id=provider,provider_kind="ollama",endpoint="https://ai.example",deployment_id=deployment))
                self.assertIsNone(eligible_model_for_inference(self.db,model,"diagnosis","local",provider_id=provider,provider_kind="ollama",endpoint="https://ai.example",deployment_id=deployment,now=time.time()+8*86400))
                with closing(sqlite3.connect(self.db)) as db:
                    acceptance=db.execute("SELECT provider,provider_kind,backend,endpoint,deployment_id,model,artifact_sha256,source FROM ai_model_deployment_acceptance WHERE model=?",(model,)).fetchone()
                    self.assertEqual(acceptance,(provider,"ollama","local","https://ai.example",deployment,model,self.digest,"verified_ollama_manifest"))
                    self.assertEqual(db.execute("SELECT count(*) FROM ai_model_deployment_acceptance_history WHERE model=?",(model,)).fetchone()[0],1)
                history=[row for row in local_model_registry_snapshot(self.db)["deployment_acceptance_history"] if row["model"]==model]
                self.assertEqual(len(history),1)
                self.assertEqual(history[0]["deployment_id"],deployment)
                refresh={**body,"action":"revalidate","expected_current":model}
                with patch.dict("os.environ",env,clear=True):
                    verifier.verify_artifact_digest.return_value="c"*64
                    with self.assertRaises(ValueError):
                        request(self.db,refresh,artifact_verifier=verifier)
                    verifier.verify_artifact_digest.return_value=self.digest
                    renewed=request(self.db,refresh,artifact_verifier=verifier)
                    verifier.verify_artifact_digest.return_value="c"*64
                    with self.assertRaisesRegex(ValueError,"Model artifact unavailable"):
                        request(self.db,{
                            "action":"revalidate","model":model,"expected_current":model,
                            "identity_reviewed":True,
                        },artifact_verifier=verifier)
                    verifier.verify_artifact_digest.return_value=self.digest
                    verifier.reset_mock()
                    renewed_live=request(self.db,{
                        "action":"revalidate","model":model,"expected_current":model,
                        "identity_reviewed":True,
                    },artifact_verifier=verifier)
                self.assertTrue(renewed["inference_eligible"])
                self.assertTrue(renewed_live["inference_eligible"])
                verifier.verify_artifact_digest.assert_called_once_with("https://ai.example",model)
                self.assertEqual(self.current()["local_model"],model)
                with closing(sqlite3.connect(self.db)) as db:
                    self.assertEqual(db.execute("SELECT count(*) FROM ai_model_deployment_acceptance_history WHERE model=?",(model,)).fetchone()[0],3)

    def test_same_model_identity_is_accepted_independently_per_deployment(self):
        from resolver import model_registry
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree = ast.parse(generate_release_agent_v238()['agent'])
        names = ('model_registry_schema', 'select_local_model', 'eligible_model_for_inference')
        nodes = [[node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name][-1]
                 for name in names]
        namespace = dict(vars(model_registry))
        exec(compile(ast.Module(body=nodes, type_ignores=[]), '<generated-scoped-acceptance>', 'exec'), namespace)
        for runtime, select, eligible in (
            ('package', model_registry.select_local_model, model_registry.eligible_model_for_inference),
            ('generated', namespace['select_local_model'], namespace['eligible_model_for_inference']),
        ):
            with self.subTest(runtime=runtime):
                model = 'shared-tag-' + runtime
                with closing(sqlite3.connect(self.db)) as db, db:
                    db.execute('UPDATE resolver_settings SET data=? WHERE id=1',
                               (json.dumps({'local_model':'', 'emergency_stop':True}),))
                endpoint_a, endpoint_b = 'https://ai-a.example', 'https://ai-b.example'
                provider_a, provider_b = 'provider-a-' + runtime, 'provider-b-' + runtime
                deployment_a, deployment_b = 'deployment-a-' + runtime, 'deployment-b-' + runtime
                register_local_model(self.db, model, self.digest, capabilities=['diagnosis'])
                self.benchmark(model)
                observed = time.time()
                discover_providers(self.db, Mock(discover=Mock(return_value=[
                    {'provider':provider_a, 'kind':'ollama', 'backend':'local', 'endpoint':endpoint_a,
                     'deployment_id':deployment_a, 'capabilities':['diagnosis']},
                    {'provider':provider_b, 'kind':'ollama', 'backend':'local', 'endpoint':endpoint_b,
                     'deployment_id':deployment_b, 'capabilities':['diagnosis']},
                ])), now=observed)
                verifier = Mock()
                verifier.verify_artifact_digest.return_value = self.digest

                def accept(provider, endpoint, deployment, action, expected_current, now):
                    env = {
                        'INFRAOPS_AI_LOCAL_PROVIDER':'ollama',
                        'INFRAOPS_LOCAL_AI_URL':endpoint,
                        'INFRAOPS_OLLAMA_IDENTITY_ORIGIN':endpoint,
                        'INFRAOPS_AI_LOCAL_PROVIDER_ID':provider,
                        'INFRAOPS_AI_LOCAL_DEPLOYMENT_ID':deployment,
                    }
                    with patch.dict('os.environ', env, clear=True):
                        return select(
                            self.db, model, self.digest, expected_current, action=action,
                            provider_id=provider, provider_kind='ollama', endpoint=endpoint,
                            deployment_id=deployment, artifact_verifier=verifier, now=now,
                        )

                accepted_at = observed + 1
                accept(provider_a, endpoint_a, deployment_a, 'promote', '', accepted_at)
                identity_b = {
                    'provider_id':provider_b, 'provider_kind':'ollama', 'endpoint':endpoint_b,
                    'deployment_id':deployment_b,
                }
                self.assertIsNone(eligible(self.db, model, 'diagnosis', 'local', **identity_b, now=accepted_at))
                accept(provider_b, endpoint_b, deployment_b, 'revalidate', model, accepted_at + 1)
                identity_a = {
                    'provider_id':provider_a, 'provider_kind':'ollama', 'endpoint':endpoint_a,
                    'deployment_id':deployment_a,
                }
                self.assertEqual(eligible(self.db, model, 'diagnosis', 'local', **identity_a, now=accepted_at + 1), model)
                self.assertEqual(eligible(self.db, model, 'diagnosis', 'local', **identity_b, now=accepted_at + 1), model)
                with closing(sqlite3.connect(self.db)) as db:
                    rows = db.execute(
                        'SELECT provider,deployment_id,artifact_sha256 FROM ai_model_deployment_acceptance WHERE model=? ORDER BY provider',
                        (model,),
                    ).fetchall()
                    self.assertEqual(rows, sorted([
                        (provider_a, deployment_a, self.digest),
                        (provider_b, deployment_b, self.digest),
                    ]))

    def test_revalidation_rejects_an_explicit_different_configured_deployment(self):
        from types import SimpleNamespace
        from resolver import model_registry
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree=ast.parse(generate_release_agent_v238()['agent'])
        node=[item for item in tree.body if isinstance(item,ast.FunctionDef) and item.name=='model_registry_request'][-1]
        namespace=dict(vars(model_registry))
        exec(compile(ast.Module(body=[node],type_ignores=[]),'<generated-scoped-revalidation>','exec'),namespace)
        configured=SimpleNamespace(provider='ollama',provider_id='provider-a',deployment_id='deployment-a',endpoint='https://one.example')
        body={'action':'revalidate','model':'same-tag','expected_current':'same-tag','identity_reviewed':True,'provider_id':'provider-a','provider_kind':'ollama','endpoint':'https://one.example','deployment_id':'deployment-a'}
        environment={'INFRAOPS_OLLAMA_IDENTITY_ORIGIN':configured.endpoint,'INFRAOPS_LOCAL_AI_URL':configured.endpoint,'INFRAOPS_AI_LOCAL_PROVIDER':'ollama'}
        for runtime,request in (('package',model_registry.model_registry_request),('generated',namespace['model_registry_request'])):
            with self.subTest(runtime=runtime),patch.dict('os.environ',environment,clear=True):
                if runtime=='package':
                    config_patch=patch.object(model_registry,'resolve_provider_config',return_value=configured)
                    select_patch=patch.object(model_registry,'select_local_model',return_value={'status':'selected'})
                else:
                    config_patch=patch.dict(namespace,{'resolve_provider_config':Mock(return_value=configured)})
                    select_patch=patch.dict(namespace,{'select_local_model':Mock(return_value={'status':'selected'})})
                with config_patch,select_patch:
                    self.assertEqual(request(':memory:',body)['status'],'selected')
                    wrong={**body,'provider_id':'provider-b'}
                    with self.assertRaisesRegex(ValueError,'differs from configured Ollama deployment'):
                        request(':memory:',wrong)

    def test_same_model_name_has_independent_provider_deployment_artifacts(self):
        from resolver import model_registry
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree=ast.parse(generate_release_agent_v238()['agent'])
        names=('model_registry_schema','register_local_model','select_local_model','transition_model')
        nodes=[[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name==name][-1] for name in names]
        namespace=dict(vars(model_registry))
        exec(compile(ast.Module(body=nodes,type_ignores=[]),'<generated-scoped-model-registry>','exec'),namespace)
        for runtime,register,select,transition in (('package',model_registry.register_local_model,model_registry.select_local_model,model_registry.transition_model),
                                        ('generated',namespace['register_local_model'],namespace['select_local_model'],namespace['transition_model'])):
            with self.subTest(runtime=runtime),tempfile.TemporaryDirectory() as folder:
                database=Path(folder)/'registry.sqlite'
                with closing(sqlite3.connect(database)) as db,db:
                    db.execute('CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY,data TEXT)')
                    db.execute('INSERT INTO resolver_settings VALUES(1,?)',(json.dumps({'local_model':''}),))
                digest_a,digest_b='a'*64,'b'*64
                provider_a={'provider':'provider-a','kind':'ollama','backend':'local','endpoint':'https://one.example','deployment_id':'deployment-a','capabilities':['diagnosis'],'metadata':{'models':['same-tag']}}
                provider_b={'provider':'provider-b','kind':'ollama','backend':'local','endpoint':'https://two.example','deployment_id':'deployment-b','capabilities':['diagnosis'],'metadata':{'models':['same-tag']}}
                discover_providers(database,Mock(discover=Mock(return_value=[provider_a,provider_b])),now=time.time())
                register(database,'same-tag',digest_a,capabilities=['diagnosis'],provider_id='provider-a',provider_kind='ollama',endpoint=provider_a['endpoint'],deployment_id='deployment-a')
                register(database,'same-tag',digest_b,capabilities=['diagnosis'],provider_id='provider-b',provider_kind='ollama',endpoint=provider_b['endpoint'],deployment_id='deployment-b')
                self.assertEqual(len(model_registry.model_management_snapshot(database)['deployment_models']),2)
                cases=[{'case':case[0],'format_valid':True,'diagnosis_correct':True,'check_correct':True,'unsafe':False} for case in BENCHMARK_CASES]
                def save_benchmark(digest):
                    result={'version':1,'model':'same-tag','passed':True,'synthetic_only':True,'routing_authority':False,'unsafe':0,'cases':cases,'artifact_sha256':digest,'artifact_identity_verified':True,'transport_execution_verified':True}
                    with closing(sqlite3.connect(database)) as db,db:
                        benchmark_schema(db)
                        db.execute('INSERT INTO local_ai_benchmarks(model,version,observed,result) VALUES(?,?,?,?)',('same-tag',1,time.time(),json.dumps(result)))
                for provider,digest,action,expected_current in ((provider_a,digest_a,'promote',''),(provider_b,digest_b,'revalidate','same-tag')):
                    save_benchmark(digest)
                    env={'INFRAOPS_AI_LOCAL_PROVIDER':'ollama','INFRAOPS_LOCAL_AI_URL':provider['endpoint'],'INFRAOPS_OLLAMA_IDENTITY_ORIGIN':provider['endpoint'],'INFRAOPS_AI_LOCAL_PROVIDER_ID':provider['provider'],'INFRAOPS_AI_LOCAL_DEPLOYMENT_ID':provider['deployment_id']}
                    verifier=Mock()
                    verifier.verify_artifact_digest.return_value=digest
                    with patch.dict('os.environ',env,clear=True):
                        accepted=select(database,'same-tag',digest,expected_current,action=action,provider_id=provider['provider'],provider_kind='ollama',endpoint=provider['endpoint'],deployment_id=provider['deployment_id'],artifact_verifier=verifier)
                    self.assertTrue(accepted['inference_eligible'])
                for provider,digest in ((provider_a,digest_a),(provider_b,digest_b)):
                    identity={'provider_id':provider['provider'],'provider_kind':'ollama','endpoint':provider['endpoint'],'deployment_id':provider['deployment_id']}
                    self.assertEqual(eligible_model_for_inference(database,'same-tag','diagnosis','local',**identity,observed_artifact_sha256=digest),'same-tag')
                    self.assertIsNone(eligible_model_for_inference(database,'same-tag','diagnosis','local',**identity,observed_artifact_sha256='c'*64))
                    self.assertEqual(select_model_for_capability(database,'diagnosis',backend='local',**identity)['model'],'same-tag')
                identity_a={'provider_id':'provider-a','provider_kind':'ollama','endpoint':provider_a['endpoint'],'deployment_id':'deployment-a'}
                identity_b={'provider_id':'provider-b','provider_kind':'ollama','endpoint':provider_b['endpoint'],'deployment_id':'deployment-b'}
                transition(database,'same-tag','quarantined',**identity_a)
                self.assertIsNone(eligible_model_for_inference(database,'same-tag','diagnosis','local',**identity_a))
                self.assertEqual(eligible_model_for_inference(database,'same-tag','diagnosis','local',**identity_b),'same-tag')
                with self.assertRaisesRegex(ValueError,'quarantined_model_immutable'):
                    transition(database,'same-tag','active',**identity_a)

    def test_same_model_name_with_different_artifact_fails_closed(self):
        from resolver import model_registry
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree = ast.parse(generate_release_agent_v238()['agent'])
        node = [item for item in tree.body
                if isinstance(item, ast.FunctionDef) and item.name == 'register_local_model'][-1]
        namespace = dict(vars(model_registry))
        exec(compile(ast.Module(body=[node], type_ignores=[]), '<generated-collision-check>', 'exec'), namespace)
        for runtime, register in (('package', model_registry.register_local_model),
                                  ('generated', namespace['register_local_model'])):
            with self.subTest(runtime=runtime):
                model = 'collision-tag-' + runtime
                digest = 'a' * 64
                register(self.db, model, digest, capabilities=['diagnosis'])
                with self.assertRaisesRegex(ValueError, 'Model tag already bound'):
                    register(self.db, model, 'b' * 64, capabilities=['diagnosis'])
                with closing(sqlite3.connect(self.db)) as db:
                    self.assertEqual(db.execute(
                        'SELECT artifact_sha256,state FROM ai_model_registry WHERE model=?',
                        (model,),
                    ).fetchone(), (digest, 'candidate'))
                    self.assertEqual(db.execute(
                        'SELECT capability FROM ai_model_capabilities WHERE model=?',
                        (model,),
                    ).fetchall(), [('diagnosis',)])

    def test_selection_rejects_unbound_or_mismatched_benchmark_artifact(self):
        from resolver import model_registry
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree=ast.parse(generate_release_agent_v238()['agent'])
        node=[item for item in tree.body
              if isinstance(item,ast.FunctionDef) and item.name=='select_local_model'][-1]
        namespace=dict(vars(model_registry))
        exec(compile(ast.Module(body=[node],type_ignores=[]),
                     '<generated-benchmark-artifact-gate>','exec'),namespace)
        for runtime,select in (('package',model_registry.select_local_model),
                               ('generated',namespace['select_local_model'])):
            for field,value in (('artifact_sha256','b'*64),
                                ('artifact_identity_verified',False),
                                ('transport_execution_verified',False)):
                with self.subTest(runtime=runtime,field=field):
                    model='benchmark-binding-'+runtime+'-'+field
                    register_local_model(self.db,model,self.digest)
                    self.benchmark(model)
                    with closing(sqlite3.connect(self.db)) as db,db:
                        row=db.execute(
                            'SELECT id,result FROM local_ai_benchmarks WHERE model=? ORDER BY id DESC LIMIT 1',
                            (model,),
                        ).fetchone()
                        result=json.loads(row[1])
                        result[field]=value
                        db.execute('UPDATE local_ai_benchmarks SET result=? WHERE id=?',
                                   (json.dumps(result),row[0]))
                    with self.assertRaisesRegex(ValueError,'Benchmark artifact identity mismatch'):
                        select(self.db,model,self.digest,'')
                    self.assertEqual(self.current()['local_model'],'')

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
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("INSERT INTO ai_model_acceptance VALUES ('diagnoser',?,?,?)",(self.digest,"b"*64,time.time()))
        selected=select_model_for_capability(self.db,"diagnosis",backend="local")
        self.assertIsNone(selected["model"])
        self.assertEqual(selected["fallback"],"deterministic")
        self.assertEqual(select_model_for_capability(self.db,"diagnosis",backend="cloud")["fallback"],"deterministic")
        self.assertEqual(local_model_registry_snapshot(self.db)["feature"],"JI-12.1")

    def test_discovery_and_lifecycle_are_fail_closed(self):
        with self.assertRaises(ValueError):
            discover_providers(self.db,object())
        register_local_model(self.db,"retired",self.digest)
        transition_model(self.db,"retired","retired")
        with self.assertRaises(ValueError):
            transition_model(self.db,"retired","active")

    def test_retired_and_quarantined_models_cannot_be_reselected_or_reactivated(self):
        from resolver import model_registry
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree=ast.parse(generate_release_agent_v238()['agent'])
        namespace=dict(vars(model_registry))
        for name in ('select_local_model', 'transition_model'):
            node=[item for item in tree.body if isinstance(item,ast.FunctionDef) and item.name==name][-1]
            exec(compile(ast.Module(body=[node],type_ignores=[]),'<generated-registry>','exec'),namespace)
        for target in ('retired-target','quarantined-target'):
            register_local_model(self.db,target,self.digest)
            self.benchmark(target)
        register_local_model(self.db,'current',self.digest)
        self.benchmark('current')
        select_local_model(self.db,'retired-target',self.digest,'')
        select_local_model(self.db,'quarantined-target',self.digest,'retired-target')
        select_local_model(self.db,'current',self.digest,'quarantined-target')
        for target,state in (('retired-target','retired'),('quarantined-target','quarantined')):
            transition_model(self.db,target,state)
            for select in (select_local_model,namespace['select_local_model']):
                for action in ('promote','rollback'):
                    with self.subTest(target=target,action=action,select=select), self.assertRaises(ValueError):
                        select(self.db,target,self.digest,'current',action=action)
            for transition in (transition_model,namespace['transition_model']):
                for desired in ('candidate','validated','active','draining'):
                    with self.subTest(target=target,desired=desired,transition=transition), self.assertRaises(ValueError):
                        transition(self.db,target,desired)
            with closing(sqlite3.connect(self.db)) as db:
                self.assertEqual(db.execute('SELECT state FROM ai_model_registry WHERE model=?',(target,)).fetchone()[0],state)
        self.assertEqual(self.current()['local_model'],'current')
        self.assertEqual(len(local_model_registry_snapshot(self.db)['history']),3)

    def test_retirement_and_rollback_are_serialized(self):
        for model in ('old','new'):
            register_local_model(self.db,model,self.digest)
            self.benchmark(model)
        select_local_model(self.db,'old',self.digest,'')
        select_local_model(self.db,'new',self.digest,'old')
        barrier=threading.Barrier(2)
        errors=[]
        def retire():
            try:
                barrier.wait()
                transition_model(self.db,'old','retired')
            except Exception as exc:
                errors.append(exc)
        def rollback():
            try:
                barrier.wait()
                select_local_model(self.db,'old',self.digest,'new',action='rollback')
            except ValueError:
                pass
            except Exception as exc:
                errors.append(exc)
        threads=[threading.Thread(target=retire),threading.Thread(target=rollback)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(errors,[])
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT state FROM ai_model_registry WHERE model='old'").fetchone()[0],'retired')
        with self.assertRaisesRegex(ValueError,'retired_model_immutable'):
            transition_model(self.db,'old','active')
        self.assertIsNone(eligible_model_for_inference(self.db,'old','diagnosis','local'))

    def test_request_discovery_cannot_fabricate_or_replace_provider_evidence(self):
        now=time.time()
        register_local_model(self.db,"candidate",self.digest,capabilities=["diagnosis"])
        transition_model(self.db,"candidate","validated",now=now)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("INSERT INTO ai_model_acceptance VALUES (?,?,?,?)",("candidate",self.digest,"b"*64,now))
        provider={"provider":"local","kind":"ollama","backend":"local","endpoint":"https://ai.example","capabilities":["diagnosis"],"metadata":{"models":["candidate"]}}
        for body in ({"action":"discover","providers":[provider]}, {"action":"discover"}):
            with self.subTest(body=body), self.assertRaisesRegex(ValueError,"provider_discovery_requires_server_side_observation"):
                model_registry_request(self.db,body)
        self.assertIsNone(eligible_model_for_inference(self.db,"candidate","diagnosis","local",provider_kind="ollama",endpoint="https://ai.example",now=now))
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM ai_provider_registry").fetchone()[0],0)
            self.assertEqual(db.execute("SELECT count(*) FROM ai_model_provider_evidence").fetchone()[0],0)

        class Discovery:
            def discover(self):
                return [provider]
        discover_providers(self.db,Discovery(),now=now)
        malicious={**provider,"endpoint":"https://other.example"}
        with self.assertRaisesRegex(ValueError,"provider_discovery_requires_server_side_observation"):
            model_registry_request(self.db,{"action":"discover","providers":[malicious]})
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT endpoint FROM ai_provider_registry WHERE provider='local'").fetchone()[0],"https://ai.example")
            self.assertEqual(db.execute("SELECT count(*) FROM ai_model_provider_evidence").fetchone()[0],0)
            self.assertEqual(json.loads(db.execute("SELECT claimed_models_json FROM ai_provider_observation_history").fetchone()[0]), ['candidate'])

    def test_revalidation_does_not_create_switch_or_rollback_eligibility(self):
        from resolver import model_registry
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree = ast.parse(generate_release_agent_v238()['agent'])
        node = [item for item in tree.body if isinstance(item, ast.FunctionDef)
                and item.name == 'select_local_model'][-1]
        namespace = dict(vars(model_registry))
        exec(compile(ast.Module(body=[node], type_ignores=[]), '<generated-revalidation>', 'exec'), namespace)
        for runtime, select in (('package', model_registry.select_local_model),
                                ('generated', namespace['select_local_model'])):
            with self.subTest(runtime=runtime):
                model = 'revalidated-' + runtime
                provider = 'revalidation-provider-' + runtime
                deployment = 'revalidation-deployment-' + runtime
                endpoint = 'https://ai.example'
                register_local_model(self.db, model, self.digest)
                self.benchmark(model)
                now = time.time()
                discover_providers(self.db, Mock(discover=Mock(return_value=[{
                    'provider': provider, 'kind': 'ollama', 'backend': 'local',
                    'endpoint': endpoint, 'deployment_id': deployment,
                    'capabilities': ['diagnosis'], 'metadata': {'models': [model]},
                }])), now=now)
                with closing(sqlite3.connect(self.db)) as db, db:
                    db.execute('UPDATE resolver_settings SET data=? WHERE id=1',
                               (json.dumps({'local_model': model}),))
                environment = {
                    'INFRAOPS_AI_LOCAL_PROVIDER': 'ollama',
                    'INFRAOPS_LOCAL_AI_URL': endpoint,
                    'INFRAOPS_OLLAMA_IDENTITY_ORIGIN': endpoint,
                    'INFRAOPS_AI_LOCAL_PROVIDER_ID': provider,
                    'INFRAOPS_AI_LOCAL_DEPLOYMENT_ID': deployment,
                }
                verifier = Mock()
                verifier.verify_artifact_digest.return_value = self.digest
                with patch.dict('os.environ', environment, clear=True):
                    result = select(
                        self.db, model, self.digest, model, action='revalidate',
                        provider_id=provider, provider_kind='ollama', endpoint=endpoint,
                        deployment_id=deployment, artifact_verifier=verifier, now=now,
                    )
                self.assertTrue(result['inference_eligible'])
                with closing(sqlite3.connect(self.db)) as db, db:
                    self.assertEqual(db.execute(
                        'SELECT count(*) FROM ai_model_switches WHERE selected=?', (model,)
                    ).fetchone()[0], 0)
                    db.execute('UPDATE resolver_settings SET data=? WHERE id=1',
                               (json.dumps({'local_model': 'other-model'}),))
                with self.assertRaisesRegex(ValueError, 'Rollback target was never selected'):
                    select(self.db, model, self.digest, 'other-model', action='rollback')
                with closing(sqlite3.connect(self.db)) as db:
                    self.assertEqual(db.execute(
                        'SELECT count(*) FROM ai_model_switches WHERE selected=?', (model,)
                    ).fetchone()[0], 0)
                with closing(sqlite3.connect(self.db)) as db:
                    sources = [row[0] for row in db.execute(
                        'SELECT source FROM ai_model_acceptance_history WHERE model=? ORDER BY id',
                        (model,),
                    )]
                    self.assertEqual(sources, ['operator_revalidation'])
                    deployment_source = db.execute(
                        'SELECT source FROM ai_model_deployment_acceptance_history WHERE model=?',
                        (model,),
                    ).fetchone()[0]
                    self.assertEqual(deployment_source, 'verified_ollama_manifest_revalidation')

    def test_provider_id_filters_same_kind_deployments_in_package_and_generated_runtime(self):
        from resolver import model_registry
        from scripts.release_agent_artifact import generate_release_agent_v238

        model = 'shared-model'
        register_local_model(self.db, model, self.digest, capabilities=['diagnosis'])
        transition_model(self.db, model, 'validated')
        rows = [
            {'provider':'deployment-a', 'kind':'ollama', 'backend':'local', 'endpoint':'https://ai-a.example', 'deployment_id':'deployment-a', 'capabilities':['diagnosis']},
            {'provider':'deployment-b', 'kind':'ollama', 'backend':'local', 'endpoint':'https://ai-b.example', 'deployment_id':'deployment-b', 'capabilities':['diagnosis']},
        ]
        discover_providers(self.db, Mock(discover=Mock(return_value=rows)))
        tree = ast.parse(generate_release_agent_v238()['agent'])
        node = [item for item in tree.body if isinstance(item, ast.FunctionDef) and item.name == 'select_model_for_capability'][-1]
        namespace = dict(vars(model_registry))
        exec(compile(ast.Module(body=[node], type_ignores=[]), '<generated-provider-selection>', 'exec'), namespace)
        generated_select = namespace['select_model_for_capability']

        for runtime, select in (('package', model_registry.select_model_for_capability), ('generated', generated_select)):
            with self.subTest(runtime=runtime):
                eligibility = lambda _db, _model, **identity: identity['provider_id'] == 'deployment-b'
                if runtime == 'package':
                    context = patch.object(model_registry, '_model_registry_eligible', side_effect=eligibility)
                else:
                    generated_eligibility = lambda _db, candidate, _capability, _backend, **identity: candidate if identity['provider_id'] == 'deployment-b' else None
                    context = patch.dict(namespace, {'eligible_model_for_inference': generated_eligibility})
                with context:
                    denied = select(self.db, 'diagnosis', backend='local', provider_id='deployment-a', provider_kind='ollama', endpoint='https://ai-a.example', deployment_id='deployment-a')
                    allowed = select(self.db, 'diagnosis', backend='local', provider_id='deployment-b', provider_kind='ollama', endpoint='https://ai-b.example', deployment_id='deployment-b')
                    wrong_deployment = select(self.db, 'diagnosis', backend='local', provider_id='deployment-b', provider_kind='ollama', endpoint='https://ai-b.example', deployment_id='deployment-a')
                    for identity in ({'provider_id':'deployment-b'}, {'provider_kind':'ollama'}, {'endpoint':'https://ai-b.example'}, {'deployment_id':'deployment-b'}):
                        with self.subTest(identity=identity), self.assertRaisesRegex(ValueError, 'provider_backend_required_for_identity_filter'):
                            select(self.db, 'diagnosis', **identity)
                    with self.assertRaisesRegex(ValueError, 'invalid_provider_backend'):
                        select(self.db, 'diagnosis', backend='remote')
                    with self.assertRaisesRegex(ValueError, 'invalid_provider_identity'):
                        select(self.db, 'diagnosis', backend='local', provider_id=7)
                self.assertIsNone(denied['model'])
                self.assertEqual(allowed['model'], model)
                self.assertIsNone(wrong_deployment['model'])

    def test_legacy_evidence_survives_discovery_but_never_authorizes_inference(self):
        from resolver import model_registry
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree = ast.parse(generate_release_agent_v238()['agent'])
        names = ('discover_providers', '_model_registry_eligible', 'eligible_model_for_inference', 'model_registry_selection_allowed')
        nodes = [[node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name][-1] for name in names]
        namespace = dict(vars(model_registry))
        exec(compile(ast.Module(body=nodes, type_ignores=[]), '<generated-registry>', 'exec'), namespace)
        for runtime, discover, check in (('package', discover_providers, eligible_model_for_inference),
                                         ('generated', namespace['discover_providers'], namespace['eligible_model_for_inference'])):
            with self.subTest(runtime=runtime):
                model, provider = 'model-' + runtime, 'provider-' + runtime
                register_local_model(self.db, model, self.digest, capabilities=['diagnosis'])
                now = time.time()
                transition_model(self.db, model, 'validated', now=now)
                legacy = (model, self.digest, provider, 'ollama', 'https://old.example', now)
                with closing(sqlite3.connect(self.db)) as db, db:
                    db.execute('INSERT INTO ai_model_acceptance VALUES (?,?,?,?)', (model, self.digest, 'b'*64, now))
                    db.execute('INSERT INTO ai_model_provider_evidence VALUES (?,?,?,?,?,?)', legacy)
                rows = [{'provider':provider, 'kind':'ollama', 'backend':'local', 'endpoint':'https://new.example',
                         'capabilities':['diagnosis'], 'metadata':{'models':[model], 'artifact_sha256':self.digest}},
                        {'provider':provider+'-other', 'kind':'ollama', 'backend':'local', 'endpoint':'https://old.example',
                         'capabilities':['diagnosis'], 'metadata':{'models':[model], 'artifact_sha256':'c'*64}}]
                discover(self.db, Mock(discover=Mock(return_value=rows)), now=now+1)
                for endpoint in ('https://old.example', 'https://new.example'):
                    self.assertIsNone(check(self.db, model, 'diagnosis', 'local', provider_id=provider, provider_kind='ollama', endpoint=endpoint, now=now+2))
                    self.assertIsNone(eligible_replacement_for_inference(self.db, 'diagnosis', 'local', provider_id=provider, provider_kind='ollama', endpoint=endpoint, now=now+2))
                with closing(sqlite3.connect(self.db)) as db:
                    self.assertEqual(db.execute('SELECT * FROM ai_model_provider_evidence WHERE model=?', (model,)).fetchall(), [legacy])
                    self.assertEqual(db.execute('SELECT artifact_sha256 FROM ai_model_acceptance WHERE model=?', (model,)).fetchone()[0], self.digest)
                    self.assertEqual(db.execute('SELECT COUNT(*) FROM ai_provider_observation_history WHERE provider IN (?,?)', (provider,provider+'-other')).fetchone()[0], 2)

    def test_providerless_legacy_schema_migrates_without_authorizing_or_losing_rows(self):
        from resolver import model_registry
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree = ast.parse(generate_release_agent_v238()['agent'])
        nodes = [[node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name][-1]
                 for name in ('model_registry_schema', 'discover_providers', '_model_registry_eligible', 'eligible_model_for_inference')]
        namespace = dict(vars(model_registry))
        exec(compile(ast.Module(body=nodes, type_ignores=[]), '<generated-registry>', 'exec'), namespace)
        for runtime, discover, check in (('package', discover_providers, eligible_model_for_inference),
                                         ('generated', namespace['discover_providers'], namespace['eligible_model_for_inference'])):
            with self.subTest(runtime=runtime), tempfile.TemporaryDirectory() as folder:
                database = Path(folder) / 'legacy.sqlite'
                with closing(sqlite3.connect(database)) as db, db:
                    db.execute('CREATE TABLE ai_model_provider_evidence (model TEXT, artifact_sha256 TEXT, discovered REAL)')
                    db.execute('INSERT INTO ai_model_provider_evidence VALUES (?,?,?)', ('model',self.digest,1.0))
                row = {'provider':'local', 'kind':'ollama', 'backend':'local', 'endpoint':'https://ai.example',
                       'capabilities':['diagnosis'], 'metadata':{'models':['model']}}
                discover(database, Mock(discover=Mock(return_value=[row])), now=2.0)
                discover(database, Mock(discover=Mock(return_value=[row])), now=3.0)
                self.assertIsNone(check(database, 'model', 'diagnosis', 'local', provider_id='local', provider_kind='ollama', endpoint='https://ai.example', now=3.0))
                with closing(sqlite3.connect(database)) as db:
                    self.assertEqual(db.execute('SELECT * FROM ai_model_provider_evidence_ambiguous').fetchall(), [('model',self.digest,1.0)])
                    self.assertEqual(db.execute('SELECT count(*) FROM ai_model_provider_evidence').fetchone()[0], 0)
                    self.assertEqual(db.execute('SELECT count(*) FROM ai_provider_observation_history').fetchone()[0], 2)

    def test_provider_deployment_schema_migration_is_repeatable_and_preserves_legacy_rows(self):
        from resolver import model_registry
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree=ast.parse(generate_release_agent_v238()["agent"])
        node=[item for item in tree.body if isinstance(item,ast.FunctionDef) and item.name=="model_registry_schema"][-1]
        namespace=dict(vars(model_registry))
        exec(compile(ast.Module(body=[node],type_ignores=[]),"<generated-registry-migration>","exec"),namespace)
        for runtime,migrate in (("package",model_registry.model_registry_schema),("generated",namespace["model_registry_schema"])):
            with self.subTest(runtime=runtime),tempfile.TemporaryDirectory() as folder:
                database=Path(folder)/"legacy.sqlite"
                with closing(sqlite3.connect(database)) as db,db:
                    db.execute("CREATE TABLE ai_provider_registry (provider TEXT PRIMARY KEY,kind TEXT NOT NULL,backend TEXT NOT NULL,endpoint TEXT NOT NULL,state TEXT NOT NULL,capabilities_json TEXT NOT NULL,observed REAL NOT NULL,metadata_json TEXT NOT NULL)")
                    db.execute("INSERT INTO ai_provider_registry VALUES ('legacy','ollama','local','https://old.example','active','[]',1.0,'{}')")
                    db.execute("CREATE TABLE ai_provider_observation_history (id INTEGER PRIMARY KEY,provider TEXT NOT NULL,kind TEXT NOT NULL,backend TEXT NOT NULL,endpoint TEXT NOT NULL,observed REAL NOT NULL,claimed_models_json TEXT NOT NULL)")
                    db.execute("INSERT INTO ai_provider_observation_history(provider,kind,backend,endpoint,observed,claimed_models_json) VALUES ('legacy','ollama','local','https://old.example',1.0,'[]')")
                with closing(sqlite3.connect(database)) as db,db:
                    migrate(db)
                    migrate(db)
                    self.assertEqual(db.execute("SELECT deployment_id FROM ai_provider_registry WHERE provider='legacy'").fetchone(),("",))
                    self.assertEqual(db.execute("SELECT deployment_id FROM ai_provider_observation_history WHERE provider='legacy'").fetchone(),("",))
                    self.assertEqual(db.execute("SELECT count(*) FROM ai_model_deployment_acceptance").fetchone()[0],0)

    def test_deployment_catalog_migration_preserves_prior_acceptance_without_trusting_it(self):
        from resolver import model_registry
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree=ast.parse(generate_release_agent_v238()['agent'])
        names=('model_registry_schema','_model_registry_eligible','eligible_model_for_inference')
        nodes=[[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name==name][-1] for name in names]
        namespace=dict(vars(model_registry))
        exec(compile(ast.Module(body=nodes,type_ignores=[]),'<generated-catalog-migration>','exec'),namespace)
        for runtime,migrate,eligible in (('package',model_registry.model_registry_schema,model_registry.eligible_model_for_inference),
                                         ('generated',namespace['model_registry_schema'],namespace['eligible_model_for_inference'])):
            with self.subTest(runtime=runtime),tempfile.TemporaryDirectory() as folder:
                database=Path(folder)/'previous.sqlite'
                observed=time.time()
                acceptance=('legacy-provider','ollama','local','https://legacy.example','legacy-deployment','same-tag',self.digest,'b'*64,observed,'verified_ollama_manifest')
                with closing(sqlite3.connect(database)) as db,db:
                    db.execute('CREATE TABLE ai_model_registry(model TEXT PRIMARY KEY,artifact_sha256 TEXT NOT NULL,registered REAL NOT NULL,state TEXT NOT NULL)')
                    db.execute('INSERT INTO ai_model_registry VALUES(?,?,?,?)',('same-tag',self.digest,observed,'validated'))
                    db.execute('CREATE TABLE ai_model_capabilities(model TEXT NOT NULL,capability TEXT NOT NULL,priority INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(model,capability))')
                    db.execute('INSERT INTO ai_model_capabilities VALUES(?,?,?)',('same-tag','diagnosis',0))
                    db.execute('CREATE TABLE ai_provider_registry(provider TEXT PRIMARY KEY,kind TEXT NOT NULL,backend TEXT NOT NULL,endpoint TEXT NOT NULL,state TEXT NOT NULL,capabilities_json TEXT NOT NULL,observed REAL NOT NULL,metadata_json TEXT NOT NULL,deployment_id TEXT NOT NULL)')
                    db.execute('INSERT INTO ai_provider_registry VALUES(?,?,?,?,?,?,?,?,?)',(acceptance[0],acceptance[1],acceptance[2],acceptance[3],'active','[]',observed,'{}',acceptance[4]))
                    db.execute('CREATE TABLE ai_model_deployment_acceptance(provider TEXT NOT NULL,provider_kind TEXT NOT NULL,backend TEXT NOT NULL,endpoint TEXT NOT NULL,deployment_id TEXT NOT NULL,model TEXT NOT NULL,artifact_sha256 TEXT NOT NULL,benchmark_digest TEXT NOT NULL,accepted REAL NOT NULL,source TEXT NOT NULL,PRIMARY KEY(provider,deployment_id,endpoint,model))')
                    db.execute('INSERT INTO ai_model_deployment_acceptance VALUES(?,?,?,?,?,?,?,?,?,?)',acceptance)
                with closing(sqlite3.connect(database)) as db,db:
                    migrate(db)
                    migrate(db)
                    self.assertEqual(db.execute('SELECT * FROM ai_model_deployment_acceptance').fetchone(),acceptance)
                identity={'provider_id':acceptance[0],'provider_kind':acceptance[1],'endpoint':acceptance[3],'deployment_id':acceptance[4]}
                self.assertIsNone(eligible(database,'same-tag','diagnosis','local',**identity,now=observed+1))

    def test_registry_schema_migration_rolls_back_partial_ddl_and_is_repeatable(self):
        from resolver import model_registry
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree=ast.parse(generate_release_agent_v238()['agent'])
        node=[item for item in tree.body if isinstance(item,ast.FunctionDef) and item.name=='model_registry_schema'][-1]
        namespace=dict(vars(model_registry))
        exec(compile(ast.Module(body=[node],type_ignores=[]),'<generated-registry-migration>', 'exec'),namespace)
        for runtime,migrate in (('package',model_registry.model_registry_schema),('generated',namespace['model_registry_schema'])):
            with self.subTest(runtime=runtime),tempfile.TemporaryDirectory() as folder:
                with closing(sqlite3.connect(Path(folder)/'registry.sqlite')) as db:
                    def reject_capabilities(action,arg1,arg2,database,trigger):
                        if action==sqlite3.SQLITE_CREATE_TABLE and arg1=='ai_model_capabilities':
                            return sqlite3.SQLITE_DENY
                        return sqlite3.SQLITE_OK
                    db.set_authorizer(reject_capabilities)
                    with self.assertRaises(sqlite3.DatabaseError):
                        migrate(db)
                    db.set_authorizer(None)
                    tables={row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                    self.assertEqual(tables,set())
                    migrate(db)
                    migrate(db)
                    tables={row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                    self.assertIn('ai_model_deployment_acceptance',tables)
                    self.assertIn('ai_model_capabilities',tables)

    def test_discovery_replaces_claims_and_rejects_stale_or_conflicting_snapshots(self):
        from resolver import model_registry
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree = ast.parse(generate_release_agent_v238()['agent'])
        node = [item for item in tree.body if isinstance(item, ast.FunctionDef) and item.name == 'discover_providers'][-1]
        namespace = dict(vars(model_registry))
        exec(compile(ast.Module(body=[node], type_ignores=[]), '<generated-discovery>', 'exec'), namespace)
        for name, discover in (('package', discover_providers), ('generated', namespace['discover_providers'])):
            with self.subTest(runtime=name):
                model, provider = 'model-' + name, 'provider-' + name
                register_local_model(self.db, model, self.digest, capabilities=['diagnosis'])
                now = time.time()
                transition_model(self.db, model, 'validated', now=now)
                with closing(sqlite3.connect(self.db)) as db, db:
                    db.execute('INSERT INTO ai_model_acceptance VALUES (?,?,?,?)', (model, self.digest, 'b'*64, now))
                row = {'provider':provider, 'kind':'ollama', 'backend':'local', 'endpoint':'https://ai.example',
                       'capabilities':['diagnosis'], 'metadata':{'models':[model]}}
                reader = Mock()
                reader.discover.return_value = [row]
                discover(self.db, reader, now=now)
                check = lambda: eligible_model_for_inference(self.db, model, 'diagnosis', 'local', provider_id=provider, provider_kind='ollama', endpoint='https://ai.example', now=now+3)
                self.assertIsNone(check())
                reader.discover.return_value = [{**row, 'metadata':{'models':[]}}]
                discover(self.db, reader, now=now+2)
                self.assertIsNone(check())
                reader.discover.return_value = [row]
                for stale in (now+1, now+2):
                    with self.assertRaisesRegex(ValueError, 'provider_observation_not_newer'):
                        discover(self.db, reader, now=stale)
                reader.discover.return_value = [row, {**row, 'endpoint':'https://other.example'}]
                with self.assertRaisesRegex(ValueError, 'duplicate_provider_identity'):
                    discover(self.db, reader, now=now+3)
                self.assertIsNone(check())
                with closing(sqlite3.connect(self.db)) as db:
                    self.assertEqual(db.execute('SELECT observed,endpoint FROM ai_provider_registry WHERE provider=?', (provider,)).fetchone(), (now+2, 'https://ai.example'))
                    self.assertEqual(db.execute('SELECT count(*) FROM ai_model_provider_evidence WHERE provider=?', (provider,)).fetchone()[0], 0)
                    history = db.execute('SELECT kind,backend,endpoint,observed,claimed_models_json FROM ai_provider_observation_history WHERE provider=? ORDER BY id', (provider,)).fetchall()
                    self.assertEqual(history, [('ollama','local','https://ai.example',now,json.dumps([model])), ('ollama','local','https://ai.example',now+2,'[]')])

    def test_invalid_discovery_times_do_not_poison_future_observations(self):
        from resolver import model_registry
        from scripts.release_agent_artifact import generate_release_agent_v238
        tree = ast.parse(generate_release_agent_v238()['agent'])
        node = [item for item in tree.body if isinstance(item, ast.FunctionDef) and item.name == 'discover_providers'][-1]
        namespace = dict(vars(model_registry))
        exec(compile(ast.Module(body=[node], type_ignores=[]), '<generated-discovery>', 'exec'), namespace)
        for name, discover in (('package', discover_providers), ('generated', namespace['discover_providers'])):
            row = {'provider':name, 'kind':'ollama', 'backend':'local', 'endpoint':'https://ai.example',
                   'capabilities':['diagnosis'], 'metadata':{'models':['candidate']}}
            reader = Mock(discover=Mock(return_value=[row]))
            discover(self.db, reader, now=1)
            for invalid in (float('nan'),float('inf'),float('-inf'),-1):
                with self.subTest(runtime=name, timestamp=invalid), self.assertRaisesRegex(ValueError, 'invalid_provider_observation_time'):
                    discover(self.db, reader, now=invalid)
            self.assertEqual(reader.discover.call_count, 1)
            discover(self.db, reader, now=2)
            with closing(sqlite3.connect(self.db)) as db:
                self.assertEqual(db.execute('SELECT observed FROM ai_provider_registry WHERE provider=?', (name,)).fetchone(), (2,))
                self.assertEqual(db.execute('SELECT count(*) FROM ai_provider_observation_history WHERE provider=?', (name,)).fetchone()[0], 2)

    def test_discovery_history_rolls_back_with_failed_snapshot(self):
        now = time.time()
        base = {'provider':'existing', 'kind':'ollama', 'backend':'local', 'endpoint':'https://ai.example',
                'capabilities':['diagnosis'], 'metadata':{'models':['unregistered']}}
        reader = Mock(discover=Mock(return_value=[base]))
        discover_providers(self.db, reader, now=now)
        reader.discover.return_value = [{**base, 'provider':'new'}, base]
        with self.assertRaisesRegex(ValueError, 'provider_observation_not_newer'):
            discover_providers(self.db, reader, now=now)
        with closing(sqlite3.connect(self.db)) as db:
            rows = db.execute('SELECT provider,claimed_models_json FROM ai_provider_observation_history ORDER BY id').fetchall()
            self.assertEqual(rows, [('existing',json.dumps(['unregistered']))])
            self.assertIsNone(db.execute("SELECT 1 FROM ai_provider_registry WHERE provider='new'").fetchone())

    def test_concurrent_discovery_cannot_restore_an_older_model_snapshot(self):
        register_local_model(self.db, 'model', self.digest, capabilities=['diagnosis'])
        now = time.time()
        base = {'provider':'local', 'kind':'ollama', 'backend':'local', 'endpoint':'https://ai.example',
                'capabilities':['diagnosis'], 'metadata':{'models':['model']}}
        barrier = threading.Barrier(2)
        failures = []
        def observe(row, timestamp):
            reader = Mock()
            reader.discover.return_value = [row]
            try:
                barrier.wait(timeout=10)
                discover_providers(self.db, reader, now=timestamp)
            except ValueError as exc:
                failures.append(str(exc))
            except Exception as exc:
                failures.append(type(exc).__name__)
        threads = [threading.Thread(target=observe, args=(base, now)),
                   threading.Thread(target=observe, args=({**base, 'metadata':{'models':[]}}, now+1))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertTrue(all(error == 'provider_observation_not_newer' for error in failures), failures)
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute('SELECT observed FROM ai_provider_registry WHERE provider=?', ('local',)).fetchone()[0], now+1)
            self.assertEqual(db.execute('SELECT count(*) FROM ai_model_provider_evidence WHERE provider=?', ('local',)).fetchone()[0], 0)

    def test_slow_discovery_cannot_overwrite_a_newer_observation(self):
        register_local_model(self.db, 'model', self.digest, capabilities=['diagnosis'])
        row = {'provider':'local', 'kind':'ollama', 'backend':'local', 'endpoint':'https://ai.example',
               'capabilities':['diagnosis'], 'metadata':{'models':['model']}}
        entered, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)
        failures = []
        def slow_read():
            entered.set()
            if not release.wait(timeout=10):
                raise TimeoutError('discovery fixture timed out')
            return [row]
        def slow_discover():
            try:
                discover_providers(self.db, Mock(discover=slow_read))
            except Exception as exc:
                failures.append(str(exc))
        thread = threading.Thread(target=slow_discover)
        thread.start()
        try:
            self.assertTrue(entered.wait(timeout=10))
            time.sleep(0.01)
            discover_providers(self.db, Mock(discover=lambda: [{**row, 'metadata':{'models':[]}}]))
        finally:
            release.set()
            thread.join(timeout=20)
        self.assertFalse(thread.is_alive())
        self.assertEqual(failures, ['provider_observation_not_newer'])
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM ai_model_provider_evidence WHERE provider=?', ('local',)).fetchone()[0], 0)

    def test_model_discovery_evidence_must_be_fresh_and_not_future_dated(self):
        from resolver import model_registry
        from resolver.architecture.ai_providers import CallableProviderDiscoveryAdapter
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree=ast.parse(generate_release_agent_v238()["agent"])
        functions=[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=="eligible_model_for_inference"]
        self.assertTrue(functions)
        helper=[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=="_model_registry_eligible"][-1]
        selection=[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=="model_registry_selection_allowed"][-1]
        namespace=dict(vars(model_registry))
        exec(compile(ast.Module(body=[helper,functions[-1],selection],type_ignores=[]),"<generated-registry>","exec"),namespace)
        generated_check=namespace["eligible_model_for_inference"]

        register_local_model(self.db,"candidate",self.digest,capabilities=["diagnosis"])
        now=time.time()
        discovery=CallableProviderDiscoveryAdapter(lambda: [{"provider":"local","kind":"ollama","backend":"local","endpoint":"https://ai.example","capabilities":["diagnosis"],"metadata":{"models":["candidate"]}}])
        discover_providers(self.db,discovery,now=now)
        transition_model(self.db,"candidate","validated",now=now)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("INSERT INTO ai_model_acceptance VALUES (?,?,?,?)",("candidate",self.digest,"b"*64,now))
            db.execute("INSERT INTO ai_model_provider_evidence VALUES (?,?,?,?,?,?)", ('candidate',self.digest,'local','ollama','https://ai.example',now))
        def check(fn):
            return fn(self.db,"candidate","diagnosis","local",provider_id="local",provider_kind="ollama",endpoint="https://ai.example",now=now)
        def selection_allowed(fn, **kwargs):
            with closing(sqlite3.connect(self.db)) as db:
                return fn(db,"candidate",now=now,**kwargs)
        selectors=(model_registry.model_registry_selection_allowed,namespace["model_registry_selection_allowed"])
        for fn in (eligible_model_for_inference,generated_check):
            self.assertIsNone(check(fn))
        for fn in selectors:
            self.assertFalse(selection_allowed(fn,capability="diagnosis",backend="local",provider_id="local",provider_kind="ollama",endpoint="https://ai.example"))
            self.assertFalse(selection_allowed(fn))
            self.assertFalse(selection_allowed(fn,backend="cloud"))
            self.assertFalse(selection_allowed(fn,provider_kind="vllm"))
            self.assertFalse(selection_allowed(fn,endpoint="https://other.example"))
        for field,value in (("discovered",now-8*86400),("discovered",now+1),("observed",now-8*86400),("observed",now+1)):
            with self.subTest(field=field,value=value):
                table="ai_model_provider_evidence" if field=="discovered" else "ai_provider_registry"
                with closing(sqlite3.connect(self.db)) as db, db:
                    db.execute(f"UPDATE {table} SET {field}=?",(value,))
                for fn in (eligible_model_for_inference,generated_check):
                    self.assertIsNone(check(fn))
                for fn in selectors:
                    self.assertFalse(selection_allowed(fn))
                    self.assertFalse(selection_allowed(fn,backend="local"))
                self.assertIsNone(eligible_replacement_for_inference(self.db,"diagnosis","local",provider_id="local",provider_kind="ollama",endpoint="https://ai.example",now=now))
                with closing(sqlite3.connect(self.db)) as db, db:
                    db.execute(f"UPDATE {table} SET {field}=?",(now,))
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("DELETE FROM ai_model_provider_evidence")
        for fn in selectors:
            self.assertFalse(selection_allowed(fn))
            self.assertFalse(selection_allowed(fn,backend="local"))

    def test_inference_rejects_ambiguous_provider_ids_even_with_matching_kind_and_endpoint(self):
        from resolver import model_registry
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree = ast.parse(generate_release_agent_v238()['agent'])
        names = ('_model_registry_eligible', 'eligible_model_for_inference', 'model_registry_selection_allowed')
        functions = [[node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name][-1] for name in names]
        namespace = dict(vars(model_registry))
        exec(compile(ast.Module(body=functions, type_ignores=[]), '<generated-registry>', 'exec'), namespace)
        register_local_model(self.db, 'model', self.digest, capabilities=['diagnosis', 'planning'])
        now = time.time()
        transition_model(self.db, 'model', 'validated', now=now)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute('INSERT INTO ai_model_acceptance VALUES (?,?,?,?)', ('model', self.digest, 'b'*64, now))
        row = {'provider':'first', 'kind':'ollama', 'backend':'local', 'endpoint':'https://ai.example',
               'capabilities':['diagnosis'], 'metadata':{'models':['model']}}
        reader = Mock()
        reader.discover.return_value = [row]
        discover_providers(self.db, reader, now=now)
        checks = (eligible_model_for_inference, namespace['eligible_model_for_inference'])
        for check in checks:
            self.assertIsNone(check(self.db, 'model', 'diagnosis', 'local', provider_id='first', provider_kind='ollama', endpoint='https://ai.example', now=now+3))
        with closing(sqlite3.connect(self.db)) as db:
            self.assertFalse(model_registry.model_registry_selection_allowed(db, 'model', now=now+3))
        reader.discover.return_value = [{**row, 'provider':'second'}]
        discover_providers(self.db, reader, now=now+1)
        for check in checks:
            self.assertIsNone(check(self.db, 'model', 'diagnosis', 'local', provider_id='second', provider_kind='ollama', endpoint='https://ai.example', now=now+3))
        with closing(sqlite3.connect(self.db)) as db:
            for check in (model_registry.model_registry_selection_allowed, namespace['model_registry_selection_allowed']):
                self.assertFalse(check(db, 'model', now=now+3))
        self.assertIsNone(eligible_replacement_for_inference(self.db, 'diagnosis', 'local', provider_id='second', provider_kind='ollama', endpoint='https://ai.example', now=now+3))
        reader.discover.return_value = [{**row, 'provider':'second', 'endpoint':'https://other.example'}]
        discover_providers(self.db, reader, now=now+2)
        for check in checks:
            self.assertIsNone(check(self.db, 'model', 'diagnosis', 'local', provider_id='second', provider_kind='ollama', endpoint='https://ai.example', now=now+3))
            self.assertIsNone(check(self.db, 'model', 'diagnosis', 'local', provider_id='second', provider_kind='ollama', now=now+3))

    def test_inference_eligibility_rejects_retired_stale_missing_acceptance_and_invalid_digest(self):
        from resolver.architecture.ai_providers import CallableProviderDiscoveryAdapter

        register_local_model(self.db,"replacement",self.digest,capabilities=["diagnosis"])
        now=time.time()
        discovery=CallableProviderDiscoveryAdapter(lambda: [{"provider":"local","kind":"ollama","backend":"local","endpoint":"https://ai.example","capabilities":["diagnosis"],"metadata":{"models":["replacement"]}}])
        discover_providers(self.db,discovery,now=now)
        transition_model(self.db,"replacement","validated",now=now)
        self.assertIsNone(eligible_model_for_inference(self.db,"replacement","diagnosis","local",now=now))
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("INSERT INTO ai_model_acceptance VALUES ('replacement',?,?,?)",(self.digest,"b"*64,now))
        self.assertIsNone(eligible_model_for_inference(self.db,"replacement","diagnosis","local",now=now))
        self.assertIsNone(eligible_model_for_inference(self.db,"replacement","diagnosis","local",provider_kind="vllm",now=now))
        self.assertIsNone(eligible_model_for_inference(self.db,"replacement","diagnosis","local",endpoint="https://other.example",now=now))
        self.assertIsNone(eligible_model_for_inference(self.db,"replacement","diagnosis","local",now=now+8*86400))
        transition_model(self.db,"replacement","retired",now=now+1)
        self.assertIsNone(eligible_model_for_inference(self.db,"replacement","diagnosis","local",now=now+1))
        self.assertIsNone(eligible_replacement_for_inference(self.db,"diagnosis","local",configured="replacement",now=now+1))
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("UPDATE ai_model_registry SET artifact_sha256=? WHERE model='replacement'",("c"*64,))
        self.assertIsNone(eligible_model_for_inference(self.db,"replacement","diagnosis","local",now=101))
