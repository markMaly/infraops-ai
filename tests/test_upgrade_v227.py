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
import types
import unittest
from unittest import mock
import urllib.error

from test_upgrade_v226 import load_upgrade, staged_sources


UPGRADE = load_upgrade('227')


def request(**changes):
	value = {'_ui': 'propose_hc3_request', 'device': 'hc3', 'method': 'POST',
			 'path': '/api/devices/42/action/turnOn', 'body': '{"args":[]}',
			 'encoding': 'json', 'content_type': 'application/json'}
	value.update(changes)
	return value


class Response(io.BytesIO):
	def __init__(self, body=b'{"password":"private-response"}', code=200):
		super().__init__(body)
		self.code = code


class StagingTests(unittest.TestCase):
	def test_chain_compiles_and_repeated_upgrade_is_rejected(self):
		agent, executor = staged_sources()
		agent = UPGRADE.patch_agent(agent)
		executor = UPGRADE.patch_executor(executor)
		compile(agent, 'app.py', 'exec')
		compile(executor, 'executor.py', 'exec')
		self.assertIn('"version":"2.27"', agent)
		self.assertIn('def routeros_cli_run(', executor)
		with self.assertRaises(ValueError):
			UPGRADE.patch_agent(agent)
		with self.assertRaises(ValueError):
			UPGRADE.patch_executor(executor)
		with self.assertRaises(ValueError):
			UPGRADE.patch_executor('def fibaro_call(): pass')

	def test_real_main_stages_both_outputs_and_never_overwrites(self):
		agent, executor = staged_sources()
		with tempfile.TemporaryDirectory() as temp:
			base = Path(temp)
			(base / 'app.py').write_text(agent, encoding='utf-8')
			(base / 'executor.py').write_text(executor, encoding='utf-8')
			argv = ['upgrade', str(base / 'app.py'), str(base / 'executor.py'), str(base / 'out')]
			with mock.patch.object(sys, 'argv', argv):
				UPGRADE.main()
				for name in ('app.py', 'executor.py'):
					source = (base / 'out' / name).read_text(encoding='utf-8')
					compile(source, name, 'exec')
					if os.name == 'posix':
						self.assertEqual(stat.S_IMODE((base / 'out' / name).stat().st_mode), 0o600)
				with self.assertRaises(FileExistsError):
					UPGRADE.main()

	def test_tools_rpc_and_incident_gating(self):
		tools, calls = [], []
		env = {'NEW_TOOLS': {}, 'device_rpc': lambda q: calls.append(q) or q,
			   'add_tool': lambda *args: tools.append(args)}
		exec(UPGRADE.AGENT, env)
		env['hc3_read']({'device': 'hc3', 'path': '/api/rooms', '_ui': 'spoofed'})
		env['propose_hc3_request'](request())
		self.assertEqual(calls[0]['_ui'], 'hc3_read')
		self.assertEqual(calls[1]['_ui'], 'propose_hc3_request')
		agent, _ = staged_sources()
		node = next(n for n in ast.parse(agent).body if isinstance(n, ast.FunctionDef)
					and n.name == 'incident_read_tool')
		env['TOOLS'] = [{'name': tool[0]} for tool in tools]
		exec(compile(ast.Module(body=[node], type_ignores=[]), '<gating>', 'exec'), env)
		self.assertTrue(env['incident_read_tool']('hc3_read'))
		self.assertFalse(env['incident_read_tool']('propose_hc3_request'))


class HC3Tests(unittest.TestCase):
	@classmethod
	def setUpClass(cls):
		_, executor = staged_sources()
		cls.executor = UPGRADE.patch_executor(executor)

	def setUp(self):
		self.temp = tempfile.TemporaryDirectory()
		self.addCleanup(self.temp.cleanup)
		self.base = Path(self.temp.name)
		self.credentials = self.base / 'hc3-secret.json'
		self.credentials.write_text(json.dumps({'username': 'operator', 'password': 'private-password',
												'headers': {'X-Fibaro-Version': '2'}}), encoding='utf-8')
		self.config = {'type': 'fibaro', 'url': 'https://hc3.example:443/', 'credentials': self.credentials.name,
					   'allow_hc3_read': True, 'hc3_read_targets': ['/api/rooms', '/api/devices?offset=0'],
					   'allow_changes': ['hc3_request']}
		self.configs = {'hc3': self.config}
		self.env = {'entries': {}}
		exec(compile(self.executor, '<executor>', 'exec'), self.env)
		self.saved, self.events = [], []
		self.env.update(BASE=self.base, enrolled_devices=lambda: copy.deepcopy(self.configs),
						save=lambda e: self.saved.append(copy.deepcopy(e)),
						record=lambda e: self.events.append(copy.deepcopy(e)))
		# Windows does not expose POSIX ownership/mode semantics; test that validator separately.
		self.check_private = self.env['hc3_private_path']
		self.env['hc3_private_path'] = mock.Mock()
		self.opener = mock.Mock()
		self.opener.open.side_effect = lambda *a, **k: Response()
		self.builder = mock.patch.object(self.env['hc3_http'], 'build_opener', return_value=self.opener)
		self.builder.start()
		self.addCleanup(self.builder.stop)

	def call(self, name, *args, **kwargs):
		return self.env[name](*args, **kwargs)

	def propose(self, **changes):
		return self.call('hc3_request_propose', request(**changes))

	def read(self, path='/api/rooms'):
		return self.call('hc3_read_dispatch', {'_ui': 'hc3_read', 'device': 'hc3', 'path': path})

	def test_proposal_retains_exact_request_without_network_access(self):
		entry = self.propose()
		self.assertEqual(entry['status'], 'pending')
		self.assertEqual(entry['request']['body'], '{"args":[]}')
		self.assertNotIn('private-password', json.dumps(entry))
		self.assertNotIn('Authorization', json.dumps(entry))
		self.assertEqual(self.saved[0], entry)
		self.opener.open.assert_not_called()

	def test_all_methods_and_body_encodings(self):
		for method in ('GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'):
			with self.subTest(method=method):
				self.assertIsNone(self.call('hc3_request_data', request(method=method, encoding='none', body='', content_type='')))
		for encoding, body, expected in (('json', '{"name":"room"}', b'{"name":"room"}'),
										 ('text', 'test', b'test'),
										 ('base64', base64.b64encode(b'\x00\xff').decode(), b'\x00\xff')):
			with self.subTest(encoding=encoding):
				self.assertEqual(self.call('hc3_request_data', request(encoding=encoding, body=body)), expected)

	def test_invalid_requests_rejected_before_io(self):
		invalid = [request(method='TRACE'), request(method='post'), request(body='{' ),
				   request(body='NaN'), request(encoding='unknown'), request(encoding='base64', body='??'),
				   request(encoding='none'), request(content_type='application/json\r\nHost: attacker'),
				   request(body='x' * 25000), request(body=5), request(extra=True)]
		for value in invalid:
			with self.subTest(value=str(value)[:100]), self.assertRaises((ValueError, TypeError)):
				self.call('hc3_request_propose', value)
		self.opener.open.assert_not_called()

	def test_origin_escape_traversal_and_control_characters_rejected(self):
		for target in ('https://attacker/api/rooms', '//attacker/api/rooms', '/other', '/api/../rooms',
					   '/api/%2e%2e/rooms', '/api/%252e%252e/rooms', '/api/x%2f..%2frooms',
					   '/api/rooms#fragment', '/api/rooms\r\nHost:attacker', '/api/rooms\\foo',
					   '/api/rooms%5cfoo', '/api/%3fquery', '/api/%ZZ', '/api/%00', '/api//rooms'):
			with self.subTest(target=target), self.assertRaises(ValueError):
				self.propose(path=target)
		self.opener.open.assert_not_called()

	def test_valid_paths_and_queries_remain_exact(self):
		for target in ('/api/rooms', '/api/globalVariables/test%20variable', '/api/devices?offset=0&limit=20',
					   '/api/scenes/12/execute', '/api/quickApp/42/files'):
			with self.subTest(target=target):
				self.assertEqual(self.propose(path=target)['request']['path'], target)

	def test_only_exact_enrolled_get_targets_can_read_without_approval(self):
		for target in ('/api/rooms', '/api/devices?offset=0'):
			self.read(target)
			req = self.opener.open.call_args.args[0]
			self.assertEqual(req.get_method(), 'GET')
			self.assertEqual(req.full_url, self.config['url'].rstrip('/') + target)
		before = self.opener.open.call_count
		for target in ('/api/callAction?deviceID=42&name=turnOn', '/api/rooms/1', '/api/devices?offset=1'):
			with self.subTest(target=target), self.assertRaises(ValueError):
				self.read(target)
		self.assertEqual(self.opener.open.call_count, before)

	def test_explicit_enrollment_required(self):
		for changes in ([], 'hc3_request', None):
			self.config['allow_changes'] = changes
			with self.assertRaises(ValueError):
				self.propose()
		for flag in (False, None, 'true', 1):
			self.config['allow_hc3_read'] = flag
			with self.assertRaises(ValueError):
				self.read()
		for configs in ({}, {'hc3': {'type': 'ssh'}}, {'hc3': {'type': 'routeros'}}):
			self.configs = configs
			with self.assertRaises(ValueError):
				self.propose()
		self.opener.open.assert_not_called()

	def test_non_https_or_ambiguous_origins_rejected(self):
		for origin in ('http://hc3', 'https://user:password@hc3', 'https://hc3/path',
					   'https://hc3?query', 'https://hc3#fragment', 'https://hc3\\@other',
					   'https://hc3\n', 'https://hc3:bad', 'https://hc3:'):
			with self.subTest(origin=origin), self.assertRaises(ValueError):
				self.config['url'] = origin
				self.propose()
		self.opener.open.assert_not_called()

	def test_credentials_and_extra_headers_stay_private(self):
		self.read()
		req = self.opener.open.call_args.args[0]
		self.assertTrue(req.get_header('Authorization').startswith('Basic '))
		self.assertEqual(req.get_header('X-fibaro-version'), '2')
		self.assertEqual(self.opener.open.call_args.kwargs['timeout'], 15)
		self.assertNotIn('private-password', json.dumps(self.events))
		for headers in ({'Host': 'other'}, {'Authorization': 'other'}, {'X-Test': 'bad\r\nHeader: value'},
						{'Proxy-Authorization': 'other'}, {'Content-Length': '0'}):
			with self.subTest(headers=headers):
				self.credentials.write_text(json.dumps({'username': 'user', 'password': 'secret', 'headers': headers}))
				with self.assertRaises(ValueError):
					self.propose()

	def test_private_paths_reject_shared_files_wrong_owner_and_symlinks(self):
		for mode, owner, directory in ((stat.S_IFREG | 0o644, 0, False),
									   (stat.S_IFREG | 0o600, 1, False),
									   (stat.S_IFLNK | 0o600, 0, False),
									   (stat.S_IFDIR | 0o755, 0, True)):
			with self.subTest(mode=mode), mock.patch.object(os, 'geteuid', return_value=0, create=True), \
					mock.patch.object(Path, 'lstat', return_value=types.SimpleNamespace(st_mode=mode, st_uid=owner)), \
					self.assertRaises(ValueError):
				self.check_private(self.credentials, directory=directory)

	def test_response_body_never_enters_rpc_or_audit(self):
		result = self.read()
		self.assertEqual(result['http_status'], 200)
		self.assertFalse(result['verified'])
		self.assertNotIn('private-response', json.dumps(result))
		self.assertNotIn('private-response', json.dumps(self.events))
		self.assertIn(b'private-response', Path(result['output']['path']).read_bytes())
		if os.name == 'posix':
			self.assertEqual(stat.S_IMODE(Path(result['output']['path']).stat().st_mode), 0o600)

	def test_response_capture_is_bounded_and_marked_truncated(self):
		self.env['HC3_RESPONSE_LIMIT'] = 100
		self.opener.open.side_effect = lambda *a, **k: Response(b'x' * 200)
		result = self.read()
		self.assertTrue(result['truncated'])
		self.assertEqual(result['output']['bytes'], 100)

	def test_http_errors_and_redirects_are_not_retried(self):
		handler = self.env['HC3NoRedirect']()
		self.assertIsNone(handler.redirect_request(None, None, 302, '', {}, 'https://other'))
		for code in (302, 401, 403, 404, 500):
			with self.subTest(code=code):
				self.opener.open.side_effect = urllib.error.HTTPError('https://hc3', code, 'error', {}, io.BytesIO(b'private-error'))
				before = self.opener.open.call_count
				result = self.read()
				self.assertEqual(result['http_status'], code)
				self.assertFalse(result['http_ok'])
				self.assertNotIn('private-error', json.dumps(result))
				self.assertEqual(self.opener.open.call_count, before + 1)

	def test_network_failure_is_reported_without_secrets_or_retry(self):
		self.opener.open.side_effect = urllib.error.URLError('private transport details')
		result = self.read()
		self.assertTrue(result['transport_error'])
		self.assertIsNone(result['http_status'])
		self.assertNotIn('private transport', json.dumps(result))
		self.opener.open.assert_called_once()

	def test_automatic_policy_and_invalid_actions_never_execute(self):
		entry = self.propose()
		for source in ('auto', 'auto_chat', 'incident'):
			with self.subTest(source=source), self.assertRaises(ValueError):
				self.call('hc3_request_decide', entry, 'approve', source)
		with self.assertRaises(ValueError):
			self.call('hc3_request_decide', entry, 'execute')
		self.opener.open.assert_not_called()

	def test_reject_expire_and_replay_protection(self):
		for action, old, expected in (('reject', False, 'rejected'), ('approve', True, 'expired')):
			entry = self.propose()
			if old:
				entry['created'] -= 601
			self.assertEqual(self.call('hc3_request_decide', entry, action)['status'], expected)
			with self.assertRaises(ValueError):
				self.call('hc3_request_decide', entry, 'approve')
		self.opener.open.assert_not_called()

	def test_changed_enrollment_or_credentials_prevents_execution(self):
		entry = self.propose()
		self.config['url'] = 'https://different'
		self.assertEqual(self.call('hc3_request_decide', entry, 'approve')['status'], 'conflict')
		self.config['url'] = 'https://hc3.example:443/'
		entry = self.propose()
		self.credentials.write_text(json.dumps({'username': 'operator', 'password': 'changed'}))
		self.assertEqual(self.call('hc3_request_decide', entry, 'approve')['status'], 'conflict')
		entry = self.propose()
		self.config['allow_changes'] = []
		self.assertEqual(self.call('hc3_request_decide', entry, 'approve')['status'], 'conflict_or_unavailable')
		self.opener.open.assert_not_called()

	def test_execution_is_saved_before_io_and_remains_unverified(self):
		entry = self.propose()

		def open_request(req, **kwargs):
			self.assertEqual(self.saved[-1]['status'], 'executing')
			self.assertEqual(self.events[-1]['status'], 'executing')
			self.assertEqual(req.get_method(), 'POST')
			self.assertEqual(req.data, b'{"args":[]}')
			return Response(b'', code=204)

		self.opener.open.side_effect = open_request
		self.env['entries'][entry['id']] = entry
		result = self.call('decide', entry['id'], 'approve')
		self.assertEqual(result['status'], 'manual_review')
		self.assertEqual(result['results']['http_status'], 204)
		self.assertFalse(result['results']['verified'])
		with self.assertRaises(ValueError):
			self.call('hc3_request_decide', entry, 'approve')
		self.opener.open.assert_called_once()

	def test_rpc_dispatch(self):
		entry = self.call('dispatch', request())
		self.assertEqual(entry['kind'], 'hc3_request')
		self.opener.open.assert_not_called()
		result = self.call('dispatch', {'_ui': 'hc3_read', 'device': 'hc3', 'path': '/api/rooms'})
		self.assertEqual(result['http_status'], 200)


if __name__ == '__main__':
	unittest.main()
