"""Generated-runtime provider transport contracts."""
from pathlib import Path
import ast
import builtins
import json
import subprocess
import sys
import threading
import traceback
import unittest
import urllib.error
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

ROOT = Path(__file__).resolve().parents[1]


class GeneratedProviderRuntimeTests(unittest.TestCase):
	def test_generator_embeds_canonical_transport_and_runtime_uses_embedded_symbols(self):
		generator235 = (ROOT / "upgrades" / "upgrade-infraops-v235.py").read_text(encoding="utf-8")
		generator238 = (ROOT / "upgrades" / "upgrade-infraops-v238.py").read_text(encoding="utf-8")
		runtime = (ROOT / "resolver" / "runtime.py").read_text(encoding="utf-8")
		self.assertIn('"infrastructure/transports/provider_http"', generator235)
		self.assertIn('"infrastructure/transports/provider_http"', generator238)
		self.assertIn("globals().get('HttpProviderTransport')", runtime)
		self.assertNotIn("from resolver.architecture import HttpProviderTransport", runtime)
		tree = ast.parse(runtime)
		resolver_ai = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'resolver_ai')
		calls = [node for node in ast.walk(resolver_ai) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'HttpProviderTransport']
		self.assertEqual(len(calls), 2)
		self.assertTrue(all(not call.args and not call.keywords for call in calls))

	def test_runtime_and_transport_parse(self):
		ast.parse((ROOT / "resolver" / "runtime.py").read_text(encoding="utf-8"))
		ast.parse((ROOT / "resolver" / "infrastructure" / "transports" / "provider_http.py").read_text(encoding="utf-8"))

	def test_package_import_orders_share_canonical_transport(self):
		for first in ('resolver.infrastructure.transports.provider_http', 'resolver.architecture'):
			code = (
				'import importlib; importlib.import_module(' + repr(first) + '); '
				'from resolver.infrastructure.transports.provider_http import HttpProviderTransport as canonical; '
				'from resolver.architecture.provider_transports import HttpProviderTransport as facade; '
				'from resolver.architecture import HttpProviderTransport as exported; '
				'assert canonical is facade is exported; '
				'assert canonical.__module__ == "resolver.infrastructure.transports.provider_http"'
			)
			with self.subTest(first=first):
				result = subprocess.run([sys.executable, '-c', code], cwd=ROOT, capture_output=True, text=True)
				self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

	def test_release_agent_with_provider_modules_compiles(self):
		from scripts.release_agent_artifact import generate_release_agent_v238

		artifact = generate_release_agent_v238()
		repeated = generate_release_agent_v238()
		self.assertTrue(artifact['agent'] == repeated['agent'])
		self.assertTrue(artifact['executor'] == repeated['executor'])
		compile(artifact["agent"], "app.py", "exec", dont_inherit=True)
		self.assertIn(b"class HttpProviderTransport", artifact["agent"])
		self.assertIn(b"def resolve_provider_config", artifact["agent"])
		self.assertIn(b"model_registry_request(DB,body,artifact_verifier=HttpProviderTransport())", artifact["agent"])
		self.assertNotIn(b"from resolver.", artifact["agent"])
		tree = ast.parse(artifact["agent"])
		ports = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "ProviderDiscoveryPort"]
		self.assertTrue(ports)
		self.assertEqual(len({ast.dump(node, include_attributes=False) for node in ports}), 1)
		registry_requests = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "model_registry_request"]
		self.assertTrue(registry_requests)
		namespace = {}
		exec(compile(ast.Module(body=[registry_requests[-1]], type_ignores=[]), '<registry>', 'exec'), namespace)
		with self.assertRaisesRegex(ValueError, 'provider_discovery_requires_server_side_observation'):
			namespace['model_registry_request']('unused', {'action': 'discover', 'providers': []})
		from resolver.infrastructure.transports import provider_http as provider_transports
		classes = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'HttpProviderTransport']
		self.assertTrue(classes)
		transport_globals = dict(vars(provider_transports))
		claims = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == '_transport_model_claim']
		self.assertTrue(claims)
		exec(compile(ast.Module(body=[claims[-1], classes[-1]], type_ignores=[]), '<generated-transport>', 'exec'), transport_globals)
		opener = MagicMock()
		opener.supports_no_redirects = True
		opener.supports_pinned_local_endpoints = True
		response = opener.open.return_value.__enter__.return_value
		response.read.return_value = b'{"candidates":[{"finishReason":"STOP","content":{"parts":[{"text":"ok"}]}}]}'
		response.status = 200
		response.headers = {}
		transport = transport_globals['HttpProviderTransport'](opener=opener)
		response.read.return_value = b'{"models":[{"name":"verified-model","digest":"' + b'a'*64 + b'"}]}'
		self.assertEqual(transport.verify_artifact_digest('https://127.0.0.1:11434', 'verified-model'), 'a'*64)
		self.assertEqual(opener.open.call_args.args[0].full_url, 'https://127.0.0.1:11434/api/tags')
		response.read.return_value = b'{"candidates":[{"finishReason":"STOP","content":{"parts":[{"text":"ok"}]}}]}'
		config = provider_transports.ProviderTransportConfig('gemini-test', api_key='gemini-secret')
		with self.assertRaises(provider_transports.ProviderTransportError) as error:
			transport.gemini(config, 'prompt')
		self.assertEqual(error.exception.classification['kind'], 'provider_model_identity_unavailable')
		response.read.return_value = b'{"modelVersion":"gemini-test","candidates":[{"finishReason":"STOP","content":{"parts":[{"text":"ok"}]}}]}'
		self.assertEqual(transport.gemini(config, 'prompt').model, 'gemini-test')
		response.read.return_value = b'{"modelVersion":"unexpected-model","candidates":[{"finishReason":"STOP","content":{"parts":[{"text":"ok"}]}}]}'
		with self.assertRaises(provider_transports.ProviderTransportError) as error:
			transport.gemini(config, 'prompt')
		self.assertEqual(error.exception.classification['kind'], 'provider_model_identity_mismatch')
		response.read.return_value = b'{"modelVersion":42,"candidates":[{"finishReason":"STOP","content":{"parts":[{"text":"ok"}]}}]}'
		with self.assertRaises(provider_transports.ProviderTransportError) as error:
			transport.gemini(config, 'prompt')
		self.assertEqual(error.exception.classification['kind'], 'invalid_provider_model_claim')
		request = opener.open.call_args.args[0]
		self.assertEqual(request.full_url, 'https://generativelanguage.googleapis.com/v1beta/models/gemini-test:generateContent')
		self.assertEqual(request.headers['X-goog-api-key'], 'gemini-secret')
		self.assertNotIn('secret', request.full_url)
		for status in (301, 307, 429, 503, None, '200', True):
			for operation in ('inference', 'discovery'):
				response.status = status
				response.read.reset_mock()
				with self.subTest(status=status, operation=operation), self.assertRaises(provider_transports.ProviderTransportError) as error:
					if operation == 'inference':
						transport.gemini(config, 'prompt')
					else:
						transport.discover_ollama()
				self.assertEqual(error.exception.classification['kind'], 'unexpected_http_status')
				response.read.assert_not_called()
		response.status = 200
		for method, payload in (
			('gemini', b'{"candidates":[{"finishReason":"MAX_TOKENS","content":{"parts":[{"text":"partial"}]}}]}'),
			('anthropic', b'{"stop_reason":"tool_use","content":[{"type":"text","text":"partial"}]}'),
			('ollama', b'{"done":true,"done_reason":"length","message":{"role":"assistant","content":"partial"}}'),
		):
			response.read.return_value = payload
			with self.subTest(method=method), self.assertRaises(provider_transports.ProviderTransportError):
				getattr(transport, method)(config, 'prompt')
		opener.reset_mock()
		for provider in ('openai', 'anthropic'):
			with self.subTest(provider=provider), self.assertRaisesRegex(ValueError, 'provider_endpoint_not_authorized'):
				getattr(transport, provider)(provider_transports.ProviderTransportConfig('model', api_key='secret', endpoint='https://evil.test'), 'prompt')
		opener.open.assert_not_called()
		with self.assertRaises(provider_transports.ProviderTransportError) as error:
			transport.openai(provider_transports.ProviderTransportConfig('model', api_key='secret'), 'x' * 1_048_576)
		self.assertEqual(error.exception.classification['kind'], 'request_too_large')
		opener.open.assert_not_called()
		opener.open.side_effect = urllib.error.URLError('sensitive-fixture-value')
		try:
			transport.gemini(config, 'prompt')
		except provider_transports.ProviderTransportError as exc:
			self.assertNotIn('sensitive-fixture-value', ''.join(traceback.format_exception(exc)))
		else:
			self.fail('transport error not raised')
		opener.open.side_effect = None
		parsers = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == '_parse_chat_completion']
		self.assertTrue(parsers)
		exec(compile(ast.Module(body=[parsers[-1]], type_ignores=[]), '<generated-chat-parser>', 'exec'), transport_globals)
		response.read.return_value = b'{"choices":[{"finish_reason":"length","message":{"content":"partial"}}]}'
		with self.assertRaises(provider_transports.ProviderTransportError):
			transport.openai_compatible('openai_compat', provider_transports.ProviderTransportConfig('local-model'), 'untrusted')
		response.read.return_value = b'{"model":"local-model","choices":[{"finish_reason":"stop","message":{"content":"ok"}}]}'
		self.assertEqual(transport.openai_compatible('openai_compat', provider_transports.ProviderTransportConfig('local-model'), 'untrusted').text, 'ok')
		parsers = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == '_parse_openai']
		self.assertTrue(parsers)
		exec(compile(ast.Module(body=[parsers[-1]], type_ignores=[]), '<generated-openai-parser>', 'exec'), transport_globals)
		response.read.return_value = b'{"status":"incomplete","output_text":"partial"}'
		with self.assertRaises(provider_transports.ProviderTransportError):
			transport.openai(provider_transports.ProviderTransportConfig('cloud-model', api_key='test'), 'prompt')
		response.read.return_value = b'{"status":"completed","model":"cloud-model","output_text":"ok"}'
		self.assertEqual(transport.openai(provider_transports.ProviderTransportConfig('cloud-model', api_key='test'), 'prompt').text, 'ok')
		self.assertEqual(json.loads(opener.open.call_args.args[0].data)['service_tier'], 'default')
		response.read.return_value = b'{"status":"completed","output_text":"ok","service_tier":"priority"}'
		with self.assertRaises(provider_transports.ProviderTransportError) as error:
			transport.openai(provider_transports.ProviderTransportConfig('cloud-model', api_key='test'), 'prompt')
		self.assertEqual(error.exception.classification['kind'], 'unverified_service_tier')
		from resolver.architecture import ai_providers
		resolvers = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'resolve_provider_config']
		self.assertTrue(resolvers)
		provider_globals = dict(vars(ai_providers))
		exec(compile(ast.Module(body=[resolvers[-1]], type_ignores=[]), '<generated-provider-config>', 'exec'), provider_globals)
		with patch.dict('os.environ', {'INFRAOPS_AI_CLOUD_SECRET_FILE': 'legacy'}, clear=True):
			with self.assertRaisesRegex(ValueError, 'ambiguous_cloud_secret_file_configuration'):
				provider_globals['resolve_provider_config']('cloud', kind='gemini', model='gemini-test')

	def test_package_and_generated_runtime_resolve_registry_without_package_dependency(self):
		from scripts.release_agent_artifact import generate_release_agent_v238
		from resolver import model_registry

		generated = generate_release_agent_v238()['agent']
		package = (ROOT / 'resolver' / 'runtime.py').read_text(encoding='utf-8')
		for name, source in (('package', package), ('generated', generated)):
			with self.subTest(runtime=name):
				tree = ast.parse(source)
				node = [item for item in tree.body if isinstance(item, ast.FunctionDef) and item.name == 'resolver_ai'][-1]
				module = ast.Module(body=[node], type_ignores=[])
				replacement = Mock(return_value='verified-model')
				config = lambda backend, *, kind, model, endpoint: SimpleNamespace(provider=kind or backend, provider_id='', endpoint=endpoint or '', model=model)
				namespace = {
					'__package__': 'resolver' if name == 'package' else '',
					'resolver_settings': lambda: {'ai_mode': 'offline', 'analysis_model': 'cloud-model'},
					'resolve_provider_config': config,
					'eligible_model_for_inference': lambda *_args, **_kwargs: None,
					'HttpProviderTransport': object,
					'ProviderTransportConfig': object,
					'ProviderTransportError': Exception,
					'resolver_threading': threading,
					'DB': 'unused',
				}
				if name == 'generated':
					namespace['eligible_replacement_for_inference'] = replacement
					original_import = builtins.__import__
					def guarded_import(module, *args, **kwargs):
						if module.startswith('resolver') or (len(args) >= 4 and args[3]):
							raise AssertionError('generated runtime attempted a package import')
						return original_import(module, *args, **kwargs)
					namespace['__builtins__'] = dict(vars(builtins), __import__=guarded_import)
				exec(compile(module, '<resolver-ai>', 'exec'), namespace)
				with patch.object(model_registry, 'eligible_replacement_for_inference', replacement), patch.dict('os.environ', {}, clear=True):
					with self.assertRaisesRegex(RuntimeError, 'Configured AI backends unavailable'):
						namespace['resolver_ai']({}, 'analysis', '', '')
				self.assertEqual(replacement.call_count, 2)
				self.assertEqual([call.args[2] for call in replacement.call_args_list], ['local', 'cloud'])

	def test_registry_uses_canonical_discovery_port(self):
		from resolver import model_registry
		from resolver.architecture.ai_providers import ProviderDiscoveryPort

		self.assertIs(model_registry.ProviderDiscoveryPort, ProviderDiscoveryPort)


if __name__ == "__main__":
	unittest.main()
