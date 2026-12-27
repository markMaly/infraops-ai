"""Provider usage must never silently erase a paid reservation."""
import ast
import json
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing, contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from resolver.architecture import HttpProviderTransport, ProviderTransportConfig, ProviderTransportError
from resolver.architecture.ai_providers import ProviderResponse, normalize_provider_response

ROOT = Path(__file__).resolve().parents[1]


def compile_cloud(node, namespace):
	module = ast.parse('def factory():\n    cloud_attempted = False\n    cloud_attempt_lock = threading.Lock()\n    return cloud\n')
	module.body[0].body.insert(-1, node)
	ast.fix_missing_locations(module)
	namespace['threading'] = threading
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
			('openai', {'status': 'completed', 'output_text': 'ok'}, 'usage', 'input_tokens', 'output_tokens'),
			('anthropic', {'stop_reason': 'end_turn', 'content': [{'type': 'text', 'text': 'ok'}]}, 'usage', 'input_tokens', 'output_tokens'),
			('gemini', {'candidates': [{'finishReason': 'STOP', 'content': {'parts': [{'text': 'ok'}]}}]}, 'usageMetadata', 'promptTokenCount', 'candidatesTokenCount'),
			('openai_compatible', {'choices': [{'finish_reason': 'stop', 'message': {'content': 'ok'}}]}, 'usage', 'prompt_tokens', 'completion_tokens'),
			('ollama', {'done': True, 'done_reason': 'stop', 'message': {'role': 'assistant', 'content': 'ok'}}, None, 'prompt_eval_count', 'eval_count'),
		)
		for method, body, usage_key, input_key, output_key in cases:
			with self.subTest(provider=method):
				opener = Mock()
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
		from scripts.release_agent_artifact import generate_release_agent_v238

		sources = (('package', (ROOT / 'resolver' / 'runtime.py').read_text(encoding='utf-8')),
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
						'case': {'fingerprint': 'fp', 'event': '{}'}, 'json': json,
						'cloud_diagnostic_prompt': lambda *_: 'safe', 'stage': 'analysis',
						'HttpProviderTransport': lambda: transport, 'ProviderTransportConfig': ProviderTransportConfig,
						'ProviderTransportError': ProviderTransportError, 'cloud_config': provider,
						'cloud_model': 'model-x', 'session': 'session', 'reserve_cost': reserve,
						'settle_cost': settle, 'check_model_eligibility': Mock(),
					}
					cloud_call = compile_cloud(cloud, namespace)
					self.assertEqual(cloud_call(), 'verified advisory')
					reserve.assert_called_once()
					if input_tokens is None:
						settle.assert_not_called()
					else:
						settle.assert_called_once_with('reservation-id', {'usage': {'input_tokens': 3, 'output_tokens': 5}})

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
			settle_globals = {'sqlite3': sqlite3, 'DB': database, 'RATES': {'model-x': (1, 1, 1)}}
			exec(compile(ast.Module(body=[settle], type_ignores=[]), '<settlement>', 'exec'), settle_globals)
			transport = SimpleNamespace(openai=Mock(return_value=ProviderResponse('advisory')))
			db = SimpleNamespace(execute=lambda *_: SimpleNamespace(fetchall=lambda: []))
			@contextmanager
			def connect(_):
				yield db
			namespace = {
				'mode': 'cloud_only', 'resolver_settings': lambda: {'ai_mode': 'cloud_only'},
				'resolver_database': SimpleNamespace(connect=connect), 'DB': database,
				'case': {'fingerprint': 'fp', 'event': '{}'}, 'json': json,
				'cloud_diagnostic_prompt': lambda *_: 'safe', 'stage': 'analysis',
				'HttpProviderTransport': lambda: transport, 'ProviderTransportConfig': ProviderTransportConfig,
				'ProviderTransportError': ProviderTransportError,
				'cloud_config': SimpleNamespace(provider='openai', credential='fixture', model='model-x', endpoint='https://api.openai.com/v1/responses'),
				'cloud_model': 'model-x', 'session': 'session', 'reserve_cost': lambda *_: 'reservation-id',
				'settle_cost': settle_globals['settle_cost'], 'check_model_eligibility': Mock(),
			}
			cloud_call = compile_cloud(cloud, namespace)
			self.assertEqual(cloud_call(), 'advisory')
			with closing(sqlite3.connect(database)) as db:
				self.assertEqual(db.execute("SELECT usd,state FROM ai_cost WHERE id='reservation-id'").fetchone(), (0.5, 'reserved'))


if __name__ == '__main__':
	unittest.main()
