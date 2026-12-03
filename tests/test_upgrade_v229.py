import ast
import base64
import copy
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock
import urllib.error

import test_upgrade_v226 as v226
import test_upgrade_v227 as v227
import test_upgrade_v228 as v228


UPGRADE = v226.load_upgrade('229')


def sources_v229():
	agent, executor = v228.sources_v228()
	return UPGRADE.patch_agent(agent), UPGRADE.patch_executor(executor)


def request(**changes):
	value = {'_ui': 'propose_technitium_request', 'device': 'dns-primary', 'method': 'POST',
			 'path': '/api/zones/records/add', 'body': 'domain=example.test&type=TXT&text=example',
			 'encoding': 'text', 'content_type': 'application/x-www-form-urlencoded'}
	value.update(changes)
	return value


class HC3CompatibilityTests(v227.HC3Tests):
	@classmethod
	def setUpClass(cls):
		_, cls.executor = sources_v229()


class QNAPSSHCompatibilityTests(v228.ManagedTests):
	@classmethod
	def setUpClass(cls):
		_, cls.source = sources_v229()


class StagingTests(unittest.TestCase):
	def test_chain_compiles_and_old_dns_tools_remain_intact(self):
		before, _ = v228.sources_v228()
		agent, executor = sources_v229()
		compile(agent, 'app.py', 'exec')
		compile(executor, 'executor.py', 'exec')
		self.assertIn('"version":"2.29"', agent)
		start = before.index('def propose_dns_edit(args):')
		end = before.index('def dns_records_tool(args):', start)
		self.assertIn(before[start:end], agent)
		for name in ('technitium_read', 'technitium_records', 'technitium_probe'):
			self.assertIn("'" + name + "'", agent)
		for name in ('hc3_rest_call', 'managed_ssh_run', 'qnap_context', 'routeros_cli_run'):
			self.assertIn('def ' + name + '(', executor)
		with self.assertRaises(ValueError):
			UPGRADE.patch_agent(agent)
		with self.assertRaises(ValueError):
			UPGRADE.patch_executor(executor)
		with self.assertRaises(ValueError):
			UPGRADE.patch_executor(v226.EXECUTOR_V221)

	def test_real_main_stages_private_outputs_without_overwriting(self):
		agent, executor = v228.sources_v228()
		with tempfile.TemporaryDirectory() as temp:
			base = Path(temp)
			(base / 'app.py').write_text(agent, encoding='utf-8')
			(base / 'executor.py').write_text(executor, encoding='utf-8')
			args = ['upgrade', str(base / 'app.py'), str(base / 'executor.py'), str(base / 'out')]
			with mock.patch.object(sys, 'argv', args):
				UPGRADE.main()
				for name in ('app.py', 'executor.py'):
					path = base / 'out' / name
					compile(path.read_text(encoding='utf-8'), name, 'exec')
					if os.name == 'posix':
						self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
				with self.assertRaises(FileExistsError):
					UPGRADE.main()

	def test_tool_routing_and_incident_gating(self):
		tools, calls = [], []
		env = {'NEW_TOOLS': {}, 'device_rpc': lambda q: calls.append(q) or q,
			   'add_tool': lambda *a: tools.append(a)}
		exec(v228.UPGRADE.AGENT, env)
		exec(UPGRADE.AGENT, env)
		for name in ('technitium_api_read', 'propose_technitium_request'):
			env['NEW_TOOLS'][name]({'_ui': 'spoofed', 'device': 'dns-primary'})
			self.assertEqual(calls[-1]['_ui'], name)
		agent, _ = sources_v229()
		node = next(n for n in ast.parse(agent).body if isinstance(n, ast.FunctionDef)
					and n.name == 'incident_read_tool')
		env['TOOLS'] = [{'name': tool[0]} for tool in tools]
		exec(compile(ast.Module(body=[node], type_ignores=[]), '<gating>', 'exec'), env)
		self.assertTrue(env['incident_read_tool']('technitium_api_read'))
		self.assertFalse(env['incident_read_tool']('propose_technitium_request'))


class TechnitiumTests(unittest.TestCase):
	@classmethod
	def setUpClass(cls):
		_, cls.source = sources_v229()

	def setUp(self):
		self.temp = tempfile.TemporaryDirectory()
		self.addCleanup(self.temp.cleanup)
		self.base = Path(self.temp.name)
		self.credentials = self.base / 'dns-token.json'
		self.credentials.write_text(json.dumps({'token': 'private-dns-token'}), encoding='utf-8')
		self.config = {'type': 'technitium', 'url': 'https://dns.example:53443/',
					   'credentials': self.credentials.name, 'allow_technitium_read': True,
					   'technitium_read_targets': ['/api/zones/list', '/api/dashboard/stats/get?type=LastHour'],
					   'allow_changes': ['technitium_request']}
		self.configs = {'dns-primary': self.config}
		self.events, self.saved = [], []
		self.env = {'entries': {}}
		exec(compile(self.source, '<executor>', 'exec'), self.env)
		self.env.update(BASE=self.base, enrolled_devices=lambda: copy.deepcopy(self.configs),
						record=lambda e: self.events.append(copy.deepcopy(e)),
						save=lambda e: self.saved.append(copy.deepcopy(e)), hc3_private_path=mock.Mock())
		self.opener = mock.Mock()
		self.opener.open.side_effect = lambda *a, **k: v227.Response(b'{"status":"ok","response":{"secret":"private-response"}}')
		patcher = mock.patch.object(self.env['hc3_http'], 'build_opener', return_value=self.opener)
		patcher.start()
		self.addCleanup(patcher.stop)

	def call(self, name, *args, **kwargs):
		return self.env[name](*args, **kwargs)

	def propose(self, **changes):
		return self.call('dispatch', request(**changes))

	def read(self, path='/api/zones/list'):
		return self.call('dispatch', {'_ui': 'technitium_api_read', 'device': 'dns-primary', 'path': path})

	def approve(self, entry):
		self.env['entries'][entry['id']] = entry
		return self.call('decide', entry['id'], 'approve')

	def test_proposal_never_executes_or_contains_authentication(self):
		entry = self.propose()
		self.assertEqual(entry['status'], 'pending')
		self.assertEqual(entry['request']['body'], request()['body'])
		self.assertNotIn('private-dns-token', json.dumps(entry))
		self.assertNotIn('Authorization', json.dumps(entry))
		self.opener.open.assert_not_called()

	def test_all_methods_and_body_formats_are_supported(self):
		for method in ('GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'):
			self.assertEqual(self.propose(method=method, body='', encoding='none', content_type='')['status'], 'pending')
		for encoding, body, content_type in (
				('json', '{"domain":"example.test"}', 'application/json'),
				('text', 'domain=example.test', 'application/x-www-form-urlencoded'),
				('base64', 'AAE=', 'application/octet-stream')):
			entry = self.propose(encoding=encoding, body=body, content_type=content_type)
			self.assertEqual(entry['request']['encoding'], encoding)
		self.opener.open.assert_not_called()

	def test_exact_enrolled_gets_and_private_bearer_authentication(self):
		for path in self.config['technitium_read_targets']:
			result = self.read(path)
			req = self.opener.open.call_args.args[0]
			self.assertEqual(req.full_url, self.config['url'].rstrip('/') + path)
			self.assertEqual(req.get_header('Authorization'), 'Bearer private-dns-token')
			self.assertNotIn('private-dns-token', req.full_url)
			self.assertEqual(req.get_method(), 'GET')
			self.assertEqual(result['api_status'], 'ok')
			self.assertTrue(result['api_ok'])
			self.assertFalse(result['verified'])
			self.assertIn('technitium-output', result['output']['path'])
			self.assertIn(b'private-response', Path(result['output']['path']).read_bytes())
			self.assertNotIn('private-response', json.dumps(result))
			self.assertNotIn('private-dns-token', json.dumps(self.events))
		for path in ('/api/cache/flush', '/api/zones/delete?zone=example.test',
					 '/api/dashboard/stats/get?type=LastDay'):
			with self.assertRaises(ValueError):
				self.read(path)
		self.assertEqual(self.opener.open.call_count, 2)

	def test_explicit_enrollment_and_type_required(self):
		for flag in (False, None, 1, 'true'):
			self.config['allow_technitium_read'] = flag
			with self.assertRaises(ValueError):
				self.read()
		for permissions in ([], 'technitium_request', None):
			self.config['allow_changes'] = permissions
			with self.assertRaises(ValueError):
				self.propose()
		for kind in ('qnap', 'fibaro', 'ssh', 'routeros'):
			self.config['type'] = kind
			with self.assertRaises(ValueError):
				self.propose()
		with self.assertRaises(ValueError):
			self.propose(device='unknown')
		self.opener.open.assert_not_called()

	def test_origin_escape_traversal_and_invalid_https_origins(self):
		for path in ('https://other/api/zones/list', '//other/api/zones/list', '/cgi-bin/example',
					 '/api/../settings', '/api/%252e%252e/settings', '/api/zones/list#fragment',
					 '/api/zones/list\r\nHost:other', '/api/%00'):
			with self.subTest(path=path), self.assertRaises(ValueError):
				self.propose(path=path)
		for origin in ('http://dns:5380', 'https://user:password@dns', 'https://dns/path',
					   'https://dns?token=secret', 'https://dns#fragment', 'https://dns:', 'https://dns:0'):
			self.config['url'] = origin
			with self.subTest(origin=origin), self.assertRaises(ValueError):
				self.propose()
		self.opener.open.assert_not_called()

	def test_public_auth_query_and_body_parameters_are_rejected(self):
		for parameter in ('token=secret', 'TOKEN=secret', '%74oken=secret', 'auth_token=secret', 'password=secret'):
			with self.subTest(parameter=parameter), self.assertRaises(ValueError):
				self.propose(path='/api/zones/list?' + parameter)
			with self.assertRaises(ValueError):
				self.propose(body=parameter)
			with self.assertRaises(ValueError):
				self.propose(body=base64.b64encode(parameter.encode()).decode(), encoding='base64')
		with self.assertRaises(ValueError):
			self.propose(body='{"token":"secret"}', encoding='json', content_type='application/json')
		self.opener.open.assert_not_called()

	def test_invalid_or_unreadable_private_tokens_rejected(self):
		for secret in ({}, {'token': ''}, {'token': 'bad\r\nX: value'}, {'token': 42}, [], {'token': 'x' * 8193}):
			self.credentials.write_text(json.dumps(secret))
			with self.subTest(secret=str(secret)[:50]), self.assertRaises(ValueError):
				self.propose()
		self.credentials.unlink()
		with self.assertRaises(OSError):
			self.propose()
		self.opener.open.assert_not_called()

	def test_api_errors_in_http_200_are_not_success_and_never_leak_details(self):
		for status in ('error', 'invalid-token', 'invalid-credentials', 'access-denied'):
			self.opener.open.side_effect = lambda *a, **k: v227.Response(json.dumps({'status': status, 'errorMessage': 'private-dns-token'}).encode())
			result = self.read()
			self.assertEqual(result['http_status'], 200)
			self.assertEqual(result['api_status'], status)
			self.assertFalse(result['api_ok'])
			self.assertFalse(result['verified'])
			self.assertNotIn('private-dns-token', json.dumps(result))

	def test_unknown_status_binary_and_truncated_bodies_remain_unverified(self):
		for body, expected in ((b'{"status":"private-status"}', 'unknown'),
							   (b'{"status":["private-status"]}', 'unknown'),
							   (b'PK\x00\x01binary backup', 'unavailable'), (b'', 'unavailable')):
			self.opener.open.side_effect = lambda *a, **k: v227.Response(body)
			result = self.read()
			self.assertEqual(result['api_status'], expected)
			self.assertIsNone(result['api_ok'])
			self.assertNotIn('private-status', json.dumps(result))
		self.env['HC3_RESPONSE_LIMIT'] = 5
		self.opener.open.side_effect = lambda *a, **k: v227.Response(b'{"status":"ok"}')
		result = self.read()
		self.assertTrue(result['truncated'])
		self.assertEqual(result['output']['bytes'], 5)
		self.assertEqual(result['api_status'], 'unavailable')

	def test_manual_approval_only_expiration_rejection_and_replay_checks(self):
		for source in ('auto', 'auto_chat', 'incident'):
			with self.assertRaises(ValueError):
				self.call('technitium_request_decide', self.propose(), 'approve', source)
		entry = self.propose()
		self.assertEqual(self.call('technitium_request_decide', entry, 'reject')['status'], 'rejected')
		entry = self.propose()
		entry['created'] -= 601
		self.assertEqual(self.approve(entry)['status'], 'expired')
		with self.assertRaises(ValueError):
			self.call('technitium_request_decide', entry, 'approve')
		with self.assertRaises(ValueError):
			self.call('technitium_request_decide', self.propose(), 'execute')
		self.opener.open.assert_not_called()

	def test_rotated_token_changed_origin_or_revoked_permission_blocks_execution(self):
		entry = self.propose()
		self.credentials.write_text(json.dumps({'token': 'rotated-token'}))
		self.assertEqual(self.approve(entry)['status'], 'conflict')
		entry = self.propose()
		self.config['url'] = 'https://other-dns:53443'
		self.assertEqual(self.approve(entry)['status'], 'conflict')
		entry = self.propose()
		self.config['allow_changes'] = []
		self.assertEqual(self.approve(entry)['status'], 'conflict_or_unavailable')
		self.opener.open.assert_not_called()

	def test_one_server_execution_is_audited_and_never_claims_verified_dns(self):
		self.configs['dns-secondary'] = dict(self.config, url='https://secondary.example:53443')
		entry = self.propose()
		def open_request(req, **kwargs):
			self.assertEqual(self.saved[-1]['status'], 'executing')
			self.assertEqual(self.events[-1]['status'], 'executing')
			self.assertTrue(req.full_url.startswith('https://dns.example:53443/'))
			self.assertEqual(req.data, request()['body'].encode())
			return v227.Response(b'{"status":"ok"}')
		self.opener.open.side_effect = open_request
		result = self.approve(entry)
		self.assertEqual(result['status'], 'manual_review')
		self.assertTrue(result['results']['api_ok'])
		self.assertFalse(result['results']['verified'])
		self.opener.open.assert_called_once()
		with self.assertRaises(ValueError):
			self.call('technitium_request_decide', entry, 'approve')

	def test_http_and_transport_errors_are_not_retried_or_exposed(self):
		self.opener.open.side_effect = urllib.error.HTTPError('https://dns', 403, 'private-error', {}, io.BytesIO(b'{"status":"error","errorMessage":"private-response"}'))
		result = self.read()
		self.assertEqual(result['http_status'], 403)
		self.assertFalse(result['api_ok'])
		self.assertNotIn('private-response', json.dumps(result))
		self.opener.open.side_effect = urllib.error.URLError('private transport info')
		result = self.approve(self.propose())
		self.assertEqual(result['status'], 'manual_review')
		self.assertTrue(result['results']['transport_error'])
		self.assertNotIn('private transport', json.dumps(result))
		self.assertEqual(self.opener.open.call_count, 2)


if __name__ == '__main__':
	unittest.main()
