"""Hybrid and legacy routing share a bounded cloud dispatch boundary."""
import ast
import json
import sqlite3
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from resolver.architecture.ai_providers import ProviderResponse
from resolver.architecture.provider_transports import ProviderTransportConfig, ProviderTransportError

ROOT = Path(__file__).resolve().parents[1]


class HybridDispatchBoundaryTests(unittest.TestCase):
	@classmethod
	def setUpClass(cls):
		from scripts.release_agent_artifact import generate_release_agent_v238

		sources = {
			'package': (ROOT / 'resolver' / 'runtime.py').read_text(encoding='utf-8'),
			'generated': generate_release_agent_v238()['agent'],
		}
		cls.functions = {}
		for name, source in sources.items():
			tree = ast.parse(source)
			cls.functions[name] = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'resolver_ai'][-1]

	def runtime(self, name, hybrid, response=None, eligibility=None, use_ports=False):
		transport = SimpleNamespace(openai=Mock(return_value=response or ProviderResponse('valid diagnostic report', 2, 3)))
		reserve = Mock(return_value='reservation')
		settle = Mock()
		settings = {'ai_mode': 'cloud_only', 'analysis_model': 'cloud-model'}

		def config(backend, *, kind, model, endpoint):
			return SimpleNamespace(provider='openai' if backend == 'cloud' else 'null',
								   model=model, endpoint='https://api.openai.com/v1/responses' if backend == 'cloud' else '',
								   credential='test-credential' if backend == 'cloud' else '', transport_enabled=backend == 'cloud')

		@contextmanager
		def connect(_):
			yield SimpleNamespace(execute=lambda *_: SimpleNamespace(fetchall=lambda: []))

		env = {
			'resolver_settings': lambda: dict(settings), 'resolve_provider_config': config,
			'eligible_replacement_for_inference': lambda _db, _capability, backend, **kwargs: kwargs['configured'] if backend == 'cloud' else '',
			'eligible_model_for_inference': eligibility or (lambda _db, model, _capability, _backend, **kwargs: model),
			'HttpProviderTransport': lambda: transport, 'ProviderTransportConfig': ProviderTransportConfig,
			'ProviderTransportError': ProviderTransportError, 'resolver_database': SimpleNamespace(connect=connect),
			'resolver_threading': threading, 'RESOLVER_BACKEND_LOCK': threading.Lock(), 'RESOLVER_BACKEND_FAILURES': {},
			'DB': 'fixture', 'json': json, 'sqlite3': sqlite3, 'time': time,
			'cloud_diagnostic_prompt': lambda *_: 'safe projection',
			'runbook_performance': lambda *_: {'verified': False},
			'adaptive_route': lambda *_: {'backends': ['cloud'], 'reason': 'fixture'},
			'adaptive_report_valid': lambda report: report.startswith('valid'),
			'resolver_log': Mock(), 'reserve_cost': reserve, 'settle_cost': settle,
			'transition_cost_dispatch': Mock(), 'hybrid_advisory_execute': hybrid,
		}
		exec(compile(ast.Module(body=[self.functions[name]], type_ignores=[]), '<resolver-ai>', 'exec'), env)
		ports = None
		if use_ports:
			from resolver.application.orchestration.composition import build_runtime_ports
			ports = build_runtime_ports(provider_config=env.pop('resolve_provider_config'),
				provider_transport=env.pop('HttpProviderTransport'),
				provider_transport_config=env.pop('ProviderTransportConfig'),
				provider_transport_error=env.pop('ProviderTransportError'))
			if use_ports == 'partial':
				ports.provider_transport = None
			elif use_ports == 'missing':
				ports = build_runtime_ports()
		case = {'id': 'case', 'generation': 1, 'fingerprint': 'fingerprint', 'event': '{}'}
		def invoke():
			with patch.dict('os.environ', {}, clear=True):
				return env['resolver_ai'](case, 'analysis', 'private evidence', 'session', runtime_ports=ports)
		return invoke, transport, reserve, settle

	def test_explicit_provider_ports_work_for_package_and_flattened_runtime(self):
		for name in self.functions:
			with self.subTest(runtime=name):
				hybrid = lambda **_: SimpleNamespace(ok=False, reason='hybrid_engine_unavailable', error_type='EngineUnavailable')
				invoke, transport, reserve, settle = self.runtime(name, hybrid, use_ports=True)
				self.assertEqual(invoke(), 'valid diagnostic report')
				transport.openai.assert_called_once()
				reserve.assert_called_once()
				settle.assert_called_once()

	def test_incomplete_provider_ports_fail_before_dispatch(self):
		for name in self.functions:
			for ports in ('missing', 'partial'):
				with self.subTest(runtime=name, ports=ports):
					invoke, transport, reserve, _ = self.runtime(name, Mock(), use_ports=ports)
					with self.assertRaisesRegex(RuntimeError, 'AI provider runtime ports unavailable'):
						invoke()
					transport.openai.assert_not_called()
					reserve.assert_not_called()

	def test_hybrid_rejection_and_exceptions_cannot_bypass_policy(self):
		def fail(**_):
			raise RuntimeError('engine error')
		for name in self.functions:
			for hybrid in (lambda **_: SimpleNamespace(ok=False, reason='privacy_denied', error_type='Denied'), fail):
				with self.subTest(runtime=name, hybrid=hybrid):
					invoke, transport, reserve, _ = self.runtime(name, hybrid)
					with self.assertRaisesRegex(RuntimeError, 'Hybrid AI blocked legacy fallback'):
						invoke()
					transport.openai.assert_not_called()
					reserve.assert_not_called()

	def test_explicit_engine_unavailability_allows_legacy_once(self):
		for name in self.functions:
			with self.subTest(runtime=name):
				hybrid = lambda **_: SimpleNamespace(ok=False, reason='hybrid_engine_unavailable', error_type='EngineUnavailable')
				invoke, transport, reserve, settle = self.runtime(name, hybrid)
				self.assertEqual(invoke(), 'valid diagnostic report')
				transport.openai.assert_called_once()
				reserve.assert_called_once()
				settle.assert_called_once()

	def test_model_revoked_during_reservation_is_not_dispatched(self):
		for name in self.functions:
			with self.subTest(runtime=name):
				hybrid = lambda **kwargs: SimpleNamespace(ok=True, report=kwargs['cloud_call']('sanitized'))
				check = Mock(side_effect=['cloud-model', None])
				invoke, transport, reserve, settle = self.runtime(name, hybrid, eligibility=check)
				with self.assertRaises(RuntimeError):
					invoke()
				reserve.assert_called_once()
				transport.openai.assert_not_called()
				settle.assert_not_called()
				self.assertEqual(check.call_count, 2)

	def test_budget_denial_is_not_retried_by_legacy(self):
		for name in self.functions:
			with self.subTest(runtime=name):
				def hybrid(**kwargs):
					try:
						kwargs['cloud_call']('sanitized')
					except RuntimeError:
						pass
					return SimpleNamespace(ok=False, reason='hybrid_engine_unavailable', error_type='EngineUnavailable')
				invoke, transport, reserve, settle = self.runtime(name, hybrid)
				reserve.side_effect = RuntimeError('budget denied')
				with self.assertRaisesRegex(RuntimeError, 'Hybrid AI blocked legacy fallback'):
					invoke()
				reserve.assert_called_once()
				transport.openai.assert_not_called()
				settle.assert_not_called()

	def test_ambiguous_dispatch_and_concurrent_reentry_never_retry_cloud(self):
		for name in self.functions:
			with self.subTest(runtime=name):
				outcomes = []
				def hybrid(**kwargs):
					barrier = threading.Barrier(2)
					def attempt():
						barrier.wait(timeout=10)
						try:
							kwargs['cloud_call']('sanitized')
						except (RuntimeError, TimeoutError) as exc:
							return str(exc)
						return 'success'
					with ThreadPoolExecutor(max_workers=2) as pool:
						futures = [pool.submit(attempt) for _ in range(2)]
						outcomes.extend(future.result(timeout=30) for future in futures)
					return SimpleNamespace(ok=False, reason='hybrid_engine_unavailable', error_type='EngineUnavailable')
				invoke, transport, reserve, settle = self.runtime(name, hybrid)
				transport.openai.side_effect = TimeoutError('ambiguous dispatch')
				with self.assertRaisesRegex(RuntimeError, 'Hybrid AI blocked legacy fallback'):
					invoke()
				self.assertCountEqual(outcomes, ['ambiguous dispatch', 'Cloud inference already attempted for this operation'])
				transport.openai.assert_called_once()
				reserve.assert_called_once()
				settle.assert_not_called()

	def test_invalid_hybrid_report_does_not_dispatch_again(self):
		for name in self.functions:
			with self.subTest(runtime=name):
				def hybrid(**kwargs):
					kwargs['cloud_call']('sanitized')
					return SimpleNamespace(ok=True, report='invalid report', reason=None, error_type=None)
				invoke, transport, reserve, settle = self.runtime(name, hybrid)
				with self.assertRaisesRegex(RuntimeError, 'Hybrid AI blocked legacy fallback'):
					invoke()
				transport.openai.assert_called_once()
				reserve.assert_called_once()
				settle.assert_called_once()


if __name__ == '__main__':
	unittest.main()
