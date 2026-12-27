"""Provider usage must never silently erase a paid reservation."""
import ast
import json
import math
import sqlite3
import tempfile
import threading
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import ANY, Mock

from resolver.architecture import HttpProviderTransport, ProviderTransportConfig, ProviderTransportError
from resolver.architecture.ai_providers import ProviderResponse, normalize_provider_response

ROOT = Path(__file__).resolve().parents[1]
TEST_TARIFF_SOURCE = 'https://pricing.example.test/openai'


def test_tariff_policy(model, rates=(1, 0.1, 2)):
	version = 'openai-test-v1'
	return {
		'RATES': {model: rates},
		'TARIFF_SOURCE_URL': TEST_TARIFF_SOURCE,
		'TARIFF_CATALOG': {('openai', version, model): (*rates, TEST_TARIFF_SOURCE)},
		'ACTIVE_PROVIDER_TARIFFS': {('openai', model): version},
	}


def compile_cloud(node, namespace):
	module = ast.parse('def factory():\n    cloud_attempted = False\n    cloud_attempt_lock = threading.Lock()\n    return cloud\n')
	module.body[0].body.insert(-1, node)
	ast.fix_missing_locations(module)
	namespace['threading'] = threading
	namespace.setdefault('transition_cost_dispatch',Mock())
	exec(compile(module, '<runtime-cloud>', 'exec'), namespace)
	return namespace['factory']()


class Response:
	status = 200
	headers = {}

	def __init__(self, value):
		self.value = json.dumps(value).encode()

	def __enter__(self):
		return self

	def __exit__(self, *_):
		return False

	def read(self, _):
		return self.value


class ProviderUsageAccountingTests(unittest.TestCase):
	def test_absent_and_invalid_usage_across_providers(self):
		cases = (
			('openai', {'model': 'model-x', 'status': 'completed', 'output_text': 'ok'}, 'usage', 'input_tokens', 'output_tokens'),
			('anthropic', {'model': 'model-x', 'stop_reason': 'end_turn', 'content': [{'type': 'text', 'text': 'ok'}]}, 'usage', 'input_tokens', 'output_tokens'),
			('gemini', {'modelVersion': 'model-x', 'candidates': [{'finishReason': 'STOP', 'content': {'parts': [{'text': 'ok'}]}}]}, 'usageMetadata', 'promptTokenCount', 'candidatesTokenCount'),
			('openai_compatible', {'model': 'model-x', 'choices': [{'finish_reason': 'stop', 'message': {'content': 'ok'}}]}, 'usage', 'prompt_tokens', 'completion_tokens'),
			('ollama', {'model': 'model-x', 'done': True, 'done_reason': 'stop', 'message': {'role': 'assistant', 'content': 'ok'}}, None, 'prompt_eval_count', 'eval_count'),
		)
		for method, body, usage_key, input_key, output_key in cases:
			with self.subTest(provider=method):
				opener = Mock()
				opener.supports_no_redirects = True
				opener.supports_pinned_local_endpoints = True
				transport = HttpProviderTransport(opener=opener)
				config = ProviderTransportConfig('model-x')
				def invoke(payload):
					opener.open.return_value = Response(payload)
					if method == 'openai_compatible':
						return transport.openai_compatible('openai_compat', config, 'prompt')
					return getattr(transport, method)(config, 'prompt')
				result = invoke(body)
				self.assertEqual((result.input_tokens, result.output_tokens), (None, None))
				if usage_key is not None:
					with self.assertRaises(ProviderTransportError):
						invoke({**body, usage_key: None})
				for invalid in (-1, True, '1', None):
					payload = dict(body)
					usage = {input_key: invalid, output_key: 2}
					if usage_key is None:
						payload.update(usage)
					else:
						payload[usage_key] = usage
					with self.subTest(invalid=invalid), self.assertRaises(ProviderTransportError):
						invoke(payload)
				payload = dict(body)
				if usage_key is None:
					payload[input_key] = 2
				else:
					payload[usage_key] = {input_key: 2}
				with self.assertRaises(ProviderTransportError):
					invoke(payload)
		self.assertEqual(normalize_provider_response({'output_text': 'ok'}, provider='openai').input_tokens, None)
		with self.assertRaises(ValueError):
			normalize_provider_response({'output_text': 'ok', 'usage': {'input_tokens': True, 'output_tokens': 2}}, provider='openai')

	def test_runtime_keeps_reservation_when_usage_is_unknown(self):
		import test_upgrade_v232 as legacy
		from scripts.release_agent_artifact import generate_release_agent_v238

		sources = (('package', (ROOT / 'resolver' / 'runtime.py').read_text(encoding='utf-8')),
				   ('v232', legacy.UPGRADE.embedded_runtime()),
				   ('generated', generate_release_agent_v238()['agent']))
		for name, source in sources:
			tree = ast.parse(source)
			runtime = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'resolver_ai'][-1]
			cloud = next(node for node in runtime.body if isinstance(node, ast.FunctionDef) and node.name == 'cloud')
			for input_tokens, output_tokens in ((None, None), (3, 5)):
				with self.subTest(runtime=name, usage=(input_tokens, output_tokens)):
					settle = Mock()
					reserve = Mock(return_value='reservation-id')
					provider = SimpleNamespace(provider='openai', credential='fixture', model='model-x', endpoint='https://api.openai.com/v1/responses')
					response = ProviderResponse('verified advisory', input_tokens, output_tokens)
					transport = SimpleNamespace(openai=Mock(return_value=response))
					db = SimpleNamespace(execute=lambda *_: SimpleNamespace(fetchall=lambda: []))
					@contextmanager
					def connect(_):
						yield db
					namespace = {
						'mode': 'cloud_only', 'resolver_settings': lambda: {'ai_mode': 'cloud_only'},
						'resolver_database': SimpleNamespace(connect=connect), 'DB': 'fixture',
						'case': {'id': 'case', 'generation': 1, 'fingerprint': 'fp', 'event': '{}'}, 'json': json,
						'cloud_diagnostic_prompt': lambda *_: 'safe', 'stage': 'analysis',
						'HttpProviderTransport': lambda: transport, 'ProviderTransportConfig': ProviderTransportConfig,
						'ProviderTransportError': ProviderTransportError, 'cloud_config': provider,
						'cloud_model': 'model-x', 'session': 'session', 'reserve_cost': reserve,
						'settle_cost': settle, 'check_model_eligibility': Mock(),
					}
					cloud_call = compile_cloud(cloud, namespace)
					self.assertEqual(cloud_call(), 'verified advisory')
					reserve.assert_called_once_with({'model': 'model-x', 'input': 'safe', 'max_output_tokens': 1000}, 'session', True, provider='openai', operation_id=ANY)
					self.assertRegex(reserve.call_args.kwargs['operation_id'], r'^resolver:[a-f0-9]{64}$')
					transport.openai.assert_called_once()
					self.assertEqual(transport.openai.call_args.args[1], 'safe')
					if input_tokens is None:
						settle.assert_not_called()
						namespace['transition_cost_dispatch'].assert_has_calls([unittest.mock.call('reservation-id','started'), unittest.mock.call('reservation-id','completed_unknown')])
					else:
						settle.assert_called_once_with('reservation-id', {'usage': {'input_tokens': 3, 'output_tokens': 5}})
						namespace['transition_cost_dispatch'].assert_called_once_with('reservation-id','started')

	def test_projected_prompt_is_budgeted_before_cloud_dispatch(self):
		import test_upgrade_v232 as legacy
		from scripts.release_agent_artifact import generate_release_agent_v238

		app_source = (ROOT / 'source' / 'app.py').read_text(encoding='utf-8')
		sources = (('package', (ROOT / 'resolver' / 'runtime.py').read_text(encoding='utf-8'), app_source),
				   ('v232', legacy.UPGRADE.embedded_runtime(), app_source),
				   ('generated', generate_release_agent_v238()['agent'], None))
		for name, runtime_source, app_source in sources:
			with self.subTest(runtime=name), tempfile.TemporaryDirectory() as directory:
				tree = ast.parse(runtime_source)
				runtime = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'resolver_ai'][-1]
				cloud = next(node for node in runtime.body if isinstance(node, ast.FunctionDef) and node.name == 'cloud')
				app_tree = ast.parse(app_source if app_source is not None else runtime_source)
				reserve = [node for node in app_tree.body if isinstance(node, ast.FunctionDef) and node.name == 'reserve_cost'][-1]
				database = str(Path(directory) / 'ledger.sqlite')
				with closing(sqlite3.connect(database)) as db, db:
					db.execute('CREATE TABLE ai_cost (id TEXT PRIMARY KEY, ts REAL, session TEXT, kind TEXT, model TEXT, input INTEGER, cached INTEGER, output INTEGER, usd REAL, state TEXT)')
					db.execute('CREATE TABLE usage (ts REAL)')
					db.execute('CREATE TABLE incidents (session TEXT)')
				settings = {'calls':500, 'daily':0.01, 'monthly':0.01, 'incident':0.01, 'prior_today_usd':0, 'prior_month_usd':0}
				def cost_sum(db, where='', args=()):
					return db.execute('SELECT COALESCE(SUM(usd),0) FROM ai_cost ' + where, args).fetchone()[0]
				ledger = {'sqlite3':sqlite3, 'DB':database, **test_tariff_policy('model-x'), 'json':json, 'math':math,
						  'uuid':uuid, 'time':time, 'periods':lambda:(None,0,0), 'budget_settings':lambda db:settings, 'cost_sum':cost_sum}
				exec(compile(ast.Module(body=[reserve], type_ignores=[]), '<reservation>', 'exec'), ledger)
				transport = SimpleNamespace(openai=Mock(return_value=ProviderResponse('advisory')), anthropic=Mock(), gemini=Mock())
				@contextmanager
				def connect(_):
					yield SimpleNamespace(execute=lambda *_: SimpleNamespace(fetchall=lambda: []))
				projected = 'safe-projection-' + 'x'*15000
				namespace = {'mode':'cloud_only', 'resolver_settings':lambda:{'ai_mode':'cloud_only'},
					'resolver_database':SimpleNamespace(connect=connect), 'DB':database,
					'case':{'id':'case', 'generation':1, 'fingerprint':'fp', 'event':'{}'}, 'json':json, 'cloud_diagnostic_prompt':lambda *_:projected,
					'stage':'analysis', 'HttpProviderTransport':lambda:transport, 'ProviderTransportConfig':ProviderTransportConfig,
					'ProviderTransportError':ProviderTransportError, 'cloud_config':SimpleNamespace(provider='openai', credential='fixture', model='model-x', endpoint='https://api.openai.com/v1/responses'),
					'cloud_model':'model-x', 'session':'session', 'reserve_cost':ledger['reserve_cost'], 'settle_cost':Mock(), 'check_model_eligibility':Mock()}
				with self.assertRaisesRegex(RuntimeError, 'AI budget blocked'):
					compile_cloud(cloud, namespace)()
				transport.openai.assert_not_called()
				with closing(sqlite3.connect(database)) as db:
					self.assertEqual(db.execute('SELECT count(*) FROM ai_cost').fetchone()[0], 0)
					self.assertEqual(db.execute('SELECT count(*) FROM usage').fetchone()[0], 0)
				settings.update(daily=1, monthly=1, incident=1)
				for provider in ('anthropic', 'gemini'):
					namespace['cloud_config'].provider = provider
					with self.subTest(provider=provider), self.assertRaisesRegex(RuntimeError, 'Provider has no verified local tariff'):
						compile_cloud(cloud, namespace)()
					getattr(transport, provider).assert_not_called()
				with closing(sqlite3.connect(database)) as db:
					self.assertEqual(db.execute('SELECT count(*) FROM ai_cost').fetchone()[0], 0)
					self.assertEqual(db.execute('SELECT count(*) FROM usage').fetchone()[0], 0)
				legacy_calls = []
				def legacy_reserve(payload, session, incident):
					legacy_calls.append((payload, session, incident))
					return 'legacy-reservation'
				namespace['reserve_cost'] = legacy_reserve
				for provider in ('anthropic', 'gemini'):
					namespace['cloud_config'].provider = provider
					with self.subTest(legacy_provider=provider), self.assertRaises(TypeError):
						compile_cloud(cloud, namespace)()
					getattr(transport, provider).assert_not_called()
				self.assertEqual(legacy_calls, [])
				namespace['cloud_config'].provider = 'openai'
				with self.assertRaises(TypeError):
					compile_cloud(cloud, namespace)()
				self.assertEqual(legacy_calls, [])
				transport.openai.assert_not_called()
				namespace['reserve_cost'] = ledger['reserve_cost']
				self.assertEqual(compile_cloud(cloud, namespace)(), 'advisory')
				transport.openai.assert_called_once()
				self.assertEqual(transport.openai.call_args.args[1], projected)
				expected = ((len(json.dumps({'model':'model-x', 'input':projected, 'max_output_tokens':1000}, ensure_ascii=True, allow_nan=False).encode())+4096)+2000)/1000000
				with closing(sqlite3.connect(database)) as db:
					row = db.execute('SELECT usd,state FROM ai_cost').fetchone()
					self.assertAlmostEqual(row[0], expected)
					self.assertEqual(row[1], 'reserved')
					self.assertNotIn(projected, repr(db.execute('SELECT * FROM ai_cost').fetchall()))
				namespace['settle_cost'].assert_not_called()

	def test_cloud_claim_prevents_concurrent_and_restarted_dispatch(self):
		import test_upgrade_v232 as legacy
		from scripts.release_agent_artifact import generate_release_agent_v238
		app_source = (ROOT / 'source' / 'app.py').read_text(encoding='utf-8')
		sources = (('package', (ROOT / 'resolver' / 'runtime.py').read_text(encoding='utf-8'), app_source),
			('v232', legacy.UPGRADE.embedded_runtime(), app_source),
			('generated', generate_release_agent_v238()['agent'], None))
		for name, runtime_source, host_source in sources:
			with self.subTest(runtime=name), tempfile.TemporaryDirectory() as directory:
				tree=ast.parse(runtime_source)
				runtime=[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=='resolver_ai'][-1]
				cloud=next(node for node in runtime.body if isinstance(node,ast.FunctionDef) and node.name=='cloud')
				host=ast.parse(host_source if host_source is not None else runtime_source)
				reserve=[node for node in host.body if isinstance(node,ast.FunctionDef) and node.name=='reserve_cost'][-1]
				transition=[node for node in host.body if isinstance(node,ast.FunctionDef) and node.name=='transition_cost_dispatch'][-1]
				database=str(Path(directory)/'ledger.sqlite')
				with closing(sqlite3.connect(database)) as db,db:
					db.execute('CREATE TABLE ai_cost (id TEXT PRIMARY KEY, ts REAL, session TEXT, kind TEXT, model TEXT, input INTEGER, cached INTEGER, output INTEGER, usd REAL, state TEXT)')
					db.execute('CREATE TABLE usage (ts REAL)')
					db.execute('CREATE TABLE incidents (session TEXT)')
				settings={'calls':500,'daily':1,'monthly':1,'incident':1,'prior_today_usd':0,'prior_month_usd':0}
				def cost_sum(db, where='', args=()):
					return db.execute('SELECT COALESCE(SUM(usd),0) FROM ai_cost '+where,args).fetchone()[0]
				ledger={'sqlite3':sqlite3,'DB':database,**test_tariff_policy('model-x'),'json':json,'math':math,
					'uuid':uuid,'time':time,'periods':lambda:(None,0,0),'budget_settings':lambda db:settings,'cost_sum':cost_sum}
				exec(compile(ast.Module(body=[reserve,transition],type_ignores=[]),'<reservation>','exec'),ledger)
				def ambiguous(*_):
					with closing(sqlite3.connect(database)) as db:
						self.assertEqual(db.execute('SELECT dispatch_state FROM ai_cost').fetchone(),('started',))
					raise TimeoutError('ambiguous dispatch')
				transport=SimpleNamespace(openai=Mock(side_effect=ambiguous))
				@contextmanager
				def connect(_):
					yield SimpleNamespace(execute=lambda *_: SimpleNamespace(fetchall=lambda: []))
				env={'mode':'cloud_only','resolver_settings':lambda:{'ai_mode':'cloud_only'},
					'resolver_database':SimpleNamespace(connect=connect),'DB':database,'case':{'id':'case','generation':1,'fingerprint':'fp','event':'{}'},
					'json':json,'cloud_diagnostic_prompt':lambda *_:'safe','stage':'analysis','HttpProviderTransport':lambda:transport,
					'ProviderTransportConfig':ProviderTransportConfig,'ProviderTransportError':ProviderTransportError,
					'cloud_config':SimpleNamespace(provider='openai',credential='fixture',model='model-x',endpoint='https://api.openai.com/v1/responses'),
					'cloud_model':'model-x','session':'session','reserve_cost':ledger['reserve_cost'],'settle_cost':Mock(),'check_model_eligibility':Mock(),
					'transition_cost_dispatch':ledger['transition_cost_dispatch']}
				barrier=threading.Barrier(2)
				def attempt():
					call=compile_cloud(cloud,dict(env))
					barrier.wait(timeout=10)
					try:
						call()
					except (RuntimeError,TimeoutError) as exc:
						return str(exc)
					return 'unexpected success'
				with ThreadPoolExecutor(max_workers=2) as pool:
					outcomes=list(pool.map(lambda _:attempt(),range(2)))
				self.assertCountEqual(outcomes,['ambiguous dispatch','AI operation already reserved; reconciliation required'])
				with self.assertRaisesRegex(RuntimeError,'AI operation already reserved'):
					compile_cloud(cloud,dict(env))()
				transport.openai.assert_called_once()
				with closing(sqlite3.connect(database)) as db,db:
					self.assertEqual(db.execute('SELECT count(*),state,dispatch_state FROM ai_cost').fetchone(),(1,'reserved','started'))
					self.assertEqual(db.execute('SELECT count(*) FROM usage').fetchone()[0],1)
					db.execute('DELETE FROM ai_cost')
					db.execute('DELETE FROM usage')
				transport.openai.reset_mock(side_effect=True,return_value=True)
				transport.openai.return_value=ProviderResponse('advisory')
				self.assertEqual(compile_cloud(cloud,dict(env))(),'advisory')
				with closing(sqlite3.connect(database)) as db,db:
					state,dispatch,amount=db.execute('SELECT state,dispatch_state,usd FROM ai_cost').fetchone()
					self.assertEqual((state,dispatch),('reserved','completed_unknown'))
					self.assertGreater(amount,0)
				with self.assertRaisesRegex(RuntimeError,'AI operation already reserved'):
					compile_cloud(cloud,dict(env))()
				transport.openai.assert_called_once()
				with closing(sqlite3.connect(database)) as db,db:
					db.execute('DELETE FROM ai_cost')
					db.execute('DELETE FROM usage')
				transport.openai.reset_mock()
				def interrupted_transition(ident,target):
					if target=='completed_unknown':
						raise RuntimeError('completion persistence interrupted')
					return ledger['transition_cost_dispatch'](ident,target)
				env['transition_cost_dispatch']=interrupted_transition
				with self.assertRaisesRegex(RuntimeError,'completion persistence interrupted'):
					compile_cloud(cloud,dict(env))()
				with closing(sqlite3.connect(database)) as db:
					state,dispatch,amount=db.execute('SELECT state,dispatch_state,usd FROM ai_cost').fetchone()
					self.assertEqual((state,dispatch),('reserved','started'))
					self.assertGreater(amount,0)
				with self.assertRaisesRegex(RuntimeError,'AI operation already reserved'):
					compile_cloud(cloud,dict(env))()
				transport.openai.assert_called_once()

	def test_reported_unverified_tier_keeps_dispatched_reservation(self):
		from scripts.release_agent_artifact import generate_release_agent_v238
		app_source=(ROOT/'source'/'app.py').read_text(encoding='utf-8')
		for name,source in (('package',(ROOT/'resolver'/'runtime.py').read_text(encoding='utf-8')),
							('generated',generate_release_agent_v238()['agent'])):
			with self.subTest(runtime=name), tempfile.TemporaryDirectory() as directory:
				tree=ast.parse(source)
				runtime=[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=='resolver_ai'][-1]
				cloud=next(node for node in runtime.body if isinstance(node,ast.FunctionDef) and node.name=='cloud')
				host=ast.parse(app_source if name=='package' else source)
				nodes=[[node for node in host.body if isinstance(node,ast.FunctionDef) and node.name==symbol][-1]
					   for symbol in ('reserve_cost','transition_cost_dispatch','settle_cost')]
				database=str(Path(directory)/'ledger.sqlite')
				with closing(sqlite3.connect(database)) as db,db:
					db.execute('CREATE TABLE ai_cost (id TEXT PRIMARY KEY, ts REAL, session TEXT, kind TEXT, model TEXT, input INTEGER, cached INTEGER, output INTEGER, usd REAL, state TEXT)')
					db.execute('CREATE TABLE usage (ts REAL)')
					db.execute('CREATE TABLE incidents (session TEXT)')
				settings={'calls':500,'daily':1,'monthly':1,'incident':1,'prior_today_usd':0,'prior_month_usd':0}
				def cost_sum(db,where='',args=()):
					return db.execute('SELECT COALESCE(SUM(usd),0) FROM ai_cost '+where,args).fetchone()[0]
				ledger={'sqlite3':sqlite3,'DB':database,**test_tariff_policy('model-x'),'json':json,'math':math,
					'uuid':uuid,'time':time,'periods':lambda:(None,0,0),'budget_settings':lambda db:settings,'cost_sum':cost_sum}
				exec(compile(ast.Module(body=nodes,type_ignores=[]),'<ledger>','exec'),ledger)
				opener=Mock()
				opener.supports_no_redirects=True
				opener.supports_pinned_local_endpoints=True
				opener.open.return_value=Response({'status':'completed','output_text':'ok','service_tier':'priority','usage':{'input_tokens':2,'output_tokens':1}})
				transport=HttpProviderTransport(opener=opener)
				@contextmanager
				def connect(_):
					yield SimpleNamespace(execute=lambda *_: SimpleNamespace(fetchall=lambda: []))
				env={'mode':'cloud_only','resolver_settings':lambda:{'ai_mode':'cloud_only'},
					'resolver_database':SimpleNamespace(connect=connect),'DB':database,'case':{'id':'case','generation':1,'fingerprint':'fp','event':'{}'},
					'json':json,'cloud_diagnostic_prompt':lambda *_:'safe','stage':'analysis','HttpProviderTransport':lambda:transport,
					'ProviderTransportConfig':ProviderTransportConfig,'ProviderTransportError':ProviderTransportError,
					'cloud_config':SimpleNamespace(provider='openai',credential='fixture',model='model-x',endpoint='https://api.openai.com/v1/responses'),
					'cloud_model':'model-x','session':'session','reserve_cost':ledger['reserve_cost'],'settle_cost':ledger['settle_cost'],
					'check_model_eligibility':Mock(),'transition_cost_dispatch':ledger['transition_cost_dispatch']}
				with self.assertRaisesRegex(RuntimeError,'openai:unverified_service_tier'):
					compile_cloud(cloud,env)()
				with closing(sqlite3.connect(database)) as db:
					state,dispatch,amount=db.execute('SELECT state,dispatch_state,usd FROM ai_cost').fetchone()
					self.assertEqual((state,dispatch),('reserved','started'))
					self.assertGreater(amount,0)

	def test_missing_episode_identity_prevents_paid_dispatch(self):
		tree=ast.parse((ROOT/'resolver'/'runtime.py').read_text(encoding='utf-8'))
		runtime=next(node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=='resolver_ai')
		cloud=next(node for node in runtime.body if isinstance(node,ast.FunctionDef) and node.name=='cloud')
		transport=SimpleNamespace(openai=Mock())
		@contextmanager
		def connect(_):
			yield SimpleNamespace(execute=lambda *_: SimpleNamespace(fetchall=lambda: []))
		reserve=Mock()
		env={'mode':'cloud_only','resolver_settings':lambda:{'ai_mode':'cloud_only'},'resolver_database':SimpleNamespace(connect=connect),
			'DB':'fixture','case':{'fingerprint':'fp','event':'{}'},'json':json,'cloud_diagnostic_prompt':lambda *_:'safe','stage':'analysis',
			'HttpProviderTransport':lambda:transport,'ProviderTransportConfig':ProviderTransportConfig,'ProviderTransportError':ProviderTransportError,
			'cloud_config':SimpleNamespace(provider='openai',credential='fixture',model='model-x',endpoint='https://api.openai.com/v1/responses'),
			'cloud_model':'model-x','session':'session','reserve_cost':reserve,'settle_cost':Mock(),'check_model_eligibility':Mock()}
		for case in ({'fingerprint':'fp','event':'{}'}, {'id':'case','generation':True,'fingerprint':'fp','event':'{}'},
				{'id':'case','generation':0,'fingerprint':'fp','event':'{}'}):
			env['case']=case
			with self.assertRaisesRegex(RuntimeError,'Durable AI operation identity unavailable'):
				compile_cloud(cloud,dict(env))()
		reserve.assert_not_called()
		transport.openai.assert_not_called()

	def test_unknown_usage_retains_persisted_ai_cost_reservation(self):
		tree = ast.parse((ROOT / 'resolver' / 'runtime.py').read_text(encoding='utf-8'))
		runtime = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'resolver_ai')
		cloud = next(node for node in runtime.body if isinstance(node, ast.FunctionDef) and node.name == 'cloud')
		app_tree = ast.parse((ROOT / 'source' / 'app.py').read_text(encoding='utf-8'))
		settle = next(node for node in app_tree.body if isinstance(node, ast.FunctionDef) and node.name == 'settle_cost')
		with tempfile.TemporaryDirectory() as directory:
			database = str(Path(directory) / 'ledger.sqlite')
			with closing(sqlite3.connect(database)) as db, db:
				db.execute('CREATE TABLE ai_cost (id TEXT PRIMARY KEY, model TEXT, input INTEGER, cached INTEGER, output INTEGER, usd REAL, state TEXT)')
				db.execute("INSERT INTO ai_cost VALUES ('reservation-id','model-x',0,0,0,0.5,'reserved')")
			settle_globals = {'sqlite3': sqlite3, 'DB': database, **test_tariff_policy('model-x', (1, 1, 1)), 'json': json, 'math': math}
			exec(compile(ast.Module(body=[settle], type_ignores=[]), '<settlement>', 'exec'), settle_globals)
			transport = SimpleNamespace(openai=Mock(return_value=ProviderResponse('advisory')))
			db = SimpleNamespace(execute=lambda *_: SimpleNamespace(fetchall=lambda: []))
			@contextmanager
			def connect(_):
				yield db
			namespace = {
				'mode': 'cloud_only', 'resolver_settings': lambda: {'ai_mode': 'cloud_only'},
				'resolver_database': SimpleNamespace(connect=connect), 'DB': database,
				'case': {'id': 'case', 'generation': 1, 'fingerprint': 'fp', 'event': '{}'}, 'json': json,
				'cloud_diagnostic_prompt': lambda *_: 'safe', 'stage': 'analysis',
				'HttpProviderTransport': lambda: transport, 'ProviderTransportConfig': ProviderTransportConfig,
				'ProviderTransportError': ProviderTransportError,
				'cloud_config': SimpleNamespace(provider='openai', credential='fixture', model='model-x', endpoint='https://api.openai.com/v1/responses'),
				'cloud_model': 'model-x', 'session': 'session', 'reserve_cost': lambda _payload, _session, _incident, **kwargs: 'reservation-id',
				'settle_cost': settle_globals['settle_cost'], 'check_model_eligibility': Mock(),
			}
			cloud_call = compile_cloud(cloud, namespace)
			self.assertEqual(cloud_call(), 'advisory')
			with closing(sqlite3.connect(database)) as db:
				self.assertEqual(db.execute("SELECT usd,state FROM ai_cost WHERE id='reservation-id'").fetchone(), (0.5, 'reserved'))


if __name__ == '__main__':
	unittest.main()
