import ast
import copy
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.error

import test_upgrade_v226 as v226
import test_upgrade_v227 as v227


UPGRADE = v226.load_upgrade('228')


def sources_v227():
	agent, executor = v226.staged_sources()
	return v227.UPGRADE.patch_agent(agent), v227.UPGRADE.patch_executor(executor)


def sources_v228():
	agent, executor = sources_v227()
	return UPGRADE.patch_agent(agent), UPGRADE.patch_executor(executor)


def api_request(**changes):
	q = {'_ui': 'propose_qnap_request', 'device': 'nas', 'method': 'POST',
		 'path': '/cgi-bin/example.cgi', 'encoding': 'text', 'body': 'operation=example',
		 'content_type': 'application/x-www-form-urlencoded'}
	q.update(changes)
	return q


class HC3CompatibilityTests(v227.HC3Tests):
	@classmethod
	def setUpClass(cls):
		_, cls.executor = sources_v228()


class StagingTests(unittest.TestCase):
	def test_chain_compiles_and_repeated_or_wrong_upgrade_is_rejected(self):
		agent, executor = sources_v228()
		compile(agent, 'app.py', 'exec')
		compile(executor, 'executor.py', 'exec')
		self.assertIn('"version":"2.28"', agent)
		for name in ('hc3_rest_call', 'routeros_cli_run', 'managed_ssh_run', 'qnap_context'):
			self.assertIn('def ' + name + '(', executor)
		with self.assertRaises(ValueError):
			UPGRADE.patch_agent(agent)
		with self.assertRaises(ValueError):
			UPGRADE.patch_executor(executor)
		with self.assertRaises(ValueError):
			UPGRADE.patch_executor(v226.EXECUTOR_V221)

	def test_real_main_stages_and_never_overwrites(self):
		agent, executor = sources_v227()
		with tempfile.TemporaryDirectory() as temp:
			base = Path(temp)
			(base / 'app.py').write_text(agent, encoding='utf-8')
			(base / 'executor.py').write_text(executor, encoding='utf-8')
			argv = ['upgrade', str(base / 'app.py'), str(base / 'executor.py'), str(base / 'out')]
			with mock.patch.object(sys, 'argv', argv):
				UPGRADE.main()
				for name in ('app.py', 'executor.py'):
					path = base / 'out' / name
					compile(path.read_text(encoding='utf-8'), name, 'exec')
					if os.name == 'posix':
						self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
				with self.assertRaises(FileExistsError):
					UPGRADE.main()

	def test_tools_dispatch_and_incident_gating(self):
		tools, calls = [], []
		env = {'NEW_TOOLS': {}, 'device_rpc': lambda q: calls.append(q) or q,
			   'add_tool': lambda *a: tools.append(a)}
		exec(UPGRADE.AGENT, env)
		for name in ('ssh_read', 'propose_ssh_command', 'qnap_read', 'propose_qnap_request'):
			env['NEW_TOOLS'][name]({'device': 'test', '_ui': 'spoofed'})
			self.assertEqual(calls[-1]['_ui'], name)
		agent, _ = sources_v228()
		node = next(n for n in ast.parse(agent).body if isinstance(n, ast.FunctionDef)
					and n.name == 'incident_read_tool')
		env['TOOLS'] = [{'name': tool[0]} for tool in tools]
		exec(compile(ast.Module(body=[node], type_ignores=[]), '<gating>', 'exec'), env)
		for name in ('ssh_read', 'qnap_read'):
			self.assertTrue(env['incident_read_tool'](name))
		for name in ('propose_ssh_command', 'propose_qnap_request'):
			self.assertFalse(env['incident_read_tool'](name))


class ManagedTests(unittest.TestCase):
	@classmethod
	def setUpClass(cls):
		_, cls.source = sources_v228()

	def setUp(self):
		self.temp = tempfile.TemporaryDirectory()
		self.addCleanup(self.temp.cleanup)
		self.base = Path(self.temp.name)
		self.credentials = self.base / 'qnap-session.json'
		self.secret = {'headers': {'Cookie': 'NAS_SID=private-cookie'}, 'query': {'sid': 'private-sid'}}
		self.credentials.write_text(json.dumps(self.secret), encoding='utf-8')
		self.nas = {'type': 'qnap', 'url': 'https://nas.example:443/', 'credentials': self.credentials.name,
					'ssh_alias': 'nas-ssh', 'allow_ssh_read': True,
					'ssh_read_commands': {'uptime': 'uptime', 'disk': 'df -h'},
					'allow_qnap_read': True, 'qnap_read_targets': ['/cgi-bin/example.cgi?func=read'],
					'allow_changes': ['ssh_command', 'qnap_request']}
		self.pi = {'type': 'ssh', 'ssh_alias': 'pi-ssh', 'allow_ssh_read': True,
				   'ssh_read_commands': {'uptime': 'uptime'}, 'allow_changes': ['ssh_command']}
		self.configs = {'nas': self.nas, 'pi': self.pi}
		self.saved, self.events = [], []
		self.env = {'entries': {}}
		exec(compile(self.source, '<executor>', 'exec'), self.env)
		self.env.update(BASE=self.base, enrolled_devices=lambda: copy.deepcopy(self.configs),
						save=lambda e: self.saved.append(copy.deepcopy(e)),
						record=lambda e: self.events.append(copy.deepcopy(e)), hc3_private_path=mock.Mock())
		self.real_ssh = self.env['managed_ssh_run']
		self.ssh = mock.Mock(return_value={'exit_code': 0, 'timed_out': False, 'output': {}, 'verified': False})
		self.env['managed_ssh_run'] = self.ssh
		self.opener = mock.Mock()
		self.opener.open.side_effect = lambda *a, **k: v227.Response(b'private-response')
		patcher = mock.patch.object(self.env['hc3_http'], 'build_opener', return_value=self.opener)
		patcher.start()
		self.addCleanup(patcher.stop)

	def call(self, name, *args, **kwargs):
		return self.env[name](*args, **kwargs)

	def ssh_propose(self, device='pi', command='uname -a'):
		return self.call('dispatch', {'_ui': 'propose_ssh_command', 'device': device, 'command': command})

	def api_propose(self, **changes):
		return self.call('dispatch', api_request(**changes))

	def api_read(self, path='/cgi-bin/example.cgi?func=read'):
		return self.call('dispatch', {'_ui': 'qnap_read', 'device': 'nas', 'path': path})

	def approve(self, entry):
		self.env['entries'][entry['id']] = entry
		return self.call('decide', entry['id'], 'approve')

	def test_qnap_and_pi_arbitrary_ssh_commands_are_proposals_only(self):
		for device in ('pi', 'nas'):
			for command in ('uname -a', 'sudo -n systemctl restart example.service',
							'printf test;\nls /tmp', 'touch /tmp/operator-approved-example'):
				with self.subTest(device=device, command=command):
					entry = self.ssh_propose(device, command)
					self.assertEqual(entry['status'], 'pending')
					self.assertEqual(entry['request']['command'], command)
		self.ssh.assert_not_called()
		self.opener.open.assert_not_called()

	def test_named_ssh_reads_have_no_user_interpolation(self):
		for device in ('pi', 'nas'):
			self.call('dispatch', {'_ui': 'ssh_read', 'device': device, 'operation': 'uptime'})
			self.assertEqual(self.ssh.call_args.args[1], 'uptime')
		for operation in ('uptime; reboot', 'unknown', []):
			with self.subTest(operation=operation), self.assertRaises(ValueError):
				self.call('dispatch', {'_ui': 'ssh_read', 'device': 'pi', 'operation': operation})
		with self.assertRaises(ValueError):
			self.call('dispatch', {'_ui': 'ssh_read', 'device': 'pi', 'operation': 'uptime', 'command': 'other'})
		self.assertEqual(self.ssh.call_count, 2)

	def test_ssh_enrollment_and_type_checks(self):
		for field, value in (('allow_changes', []), ('allow_changes', 'ssh_command'),
							 ('ssh_alias', '-bad'), ('ssh_alias', '../bad')):
			original = copy.deepcopy(self.pi)
			with self.subTest(field=field), self.assertRaises(ValueError):
				self.pi[field] = value
				self.ssh_propose()
			self.pi.clear()
			self.pi.update(original)
		self.pi['allow_ssh_read'] = 1
		with self.assertRaises(ValueError):
			self.call('dispatch', {'_ui': 'ssh_read', 'device': 'pi', 'operation': 'uptime'})
		for kind in ('fibaro', 'routeros'):
			self.pi['type'] = kind
			with self.assertRaises(ValueError):
				self.ssh_propose()
		self.ssh.assert_not_called()

	def test_invalid_ssh_commands_rejected(self):
		for command in ('', ' ', None, 1, 'a\x00', 'a\x1b', 'a\x7f', 'x' * 16385):
			with self.subTest(command=repr(command)[:50]), self.assertRaises(ValueError):
				self.ssh_propose(command=command)
		self.ssh.assert_not_called()

	def test_qnap_all_methods_and_body_formats(self):
		for method in ('GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'):
			entry = self.api_propose(method=method, body='', encoding='none', content_type='')
			self.assertEqual(entry['status'], 'pending')
		for encoding, body in (('json', '{"operation":"example"}'), ('text', 'operation=example'), ('base64', 'AAE=')):
			self.assertEqual(self.api_propose(encoding=encoding, body=body)['request']['body'], body)
		self.opener.open.assert_not_called()

	def test_qnap_uses_exact_read_targets_and_private_auth(self):
		result = self.api_read()
		req = self.opener.open.call_args.args[0]
		self.assertEqual(req.full_url, 'https://nas.example:443/cgi-bin/example.cgi?func=read&sid=private-sid')
		self.assertEqual(req.get_header('Cookie'), 'NAS_SID=private-cookie')
		self.assertEqual(req.get_method(), 'GET')
		self.assertIn('qnap-output', result['output']['path'])
		for value in (result, self.events):
			self.assertNotIn('private-sid', json.dumps(value))
			self.assertNotIn('private-cookie', json.dumps(value))
			self.assertNotIn('private-response', json.dumps(value))
		self.assertEqual(Path(result['output']['path']).read_bytes(), b'private-response')
		for path in ('/cgi-bin/example.cgi?func=write', '/cgi-bin/example.cgi', '/api/unknown'):
			with self.assertRaises(ValueError):
				self.api_read(path)
		self.opener.open.assert_called_once()

	def test_private_session_query_cannot_be_overridden(self):
		for suffix in ('sid=other', 'SID=other', '%73id=other'):
			with self.subTest(suffix=suffix), self.assertRaises(ValueError):
				self.api_propose(path='/cgi-bin/example.cgi?' + suffix)
		self.opener.open.assert_not_called()

	def test_unsafe_targets_origins_and_headers_rejected(self):
		for path in ('https://other/path', '//other/path', '/cgi-bin/../secret',
					 '/cgi-bin/%252e%252e/secret', '/cgi-bin/example.cgi#x', '/cgi-bin/x\r\nHost:other'):
			with self.subTest(path=path), self.assertRaises(ValueError):
				self.api_propose(path=path)
		for origin in ('http://nas', 'https://user:password@nas', 'https://nas/path',
					   'https://nas?sid=x', 'https://nas#x', 'https://nas:', 'https://nas:0'):
			self.nas['url'] = origin
			with self.subTest(origin=origin), self.assertRaises(ValueError):
				self.api_propose()
		self.nas['url'] = 'https://nas.example:443/'
		for headers in ({'Host': 'other'}, {'Content-Length': '0'}, {'X-Test': 'bad\r\nX: bad'},
						{'Proxy-Authorization': 'bad'}):
			self.credentials.write_text(json.dumps({'headers': headers}))
			with self.subTest(headers=headers), self.assertRaises(ValueError):
				self.api_propose()
		self.opener.open.assert_not_called()

	def test_qnap_generic_access_is_explicit_and_separate_from_ssh(self):
		self.nas['allow_changes'] = ['ssh_command']
		with self.assertRaises(ValueError):
			self.api_propose()
		self.assertEqual(self.ssh_propose('nas')['status'], 'pending')
		self.nas['allow_qnap_read'] = False
		with self.assertRaises(ValueError):
			self.api_read()
		with self.assertRaises(ValueError):
			self.api_propose(device='pi')
		self.opener.open.assert_not_called()

	def test_manual_approval_only_expiration_and_rejection(self):
		for create in (self.ssh_propose, self.api_propose):
			for source in ('auto', 'auto_chat', 'incident'):
				with self.assertRaises(ValueError):
					self.call('managed_decide', create(), 'approve', source)
			entry = create()
			self.assertEqual(self.call('managed_decide', entry, 'reject')['status'], 'rejected')
			entry = create()
			entry['created'] -= 601
			self.assertEqual(self.call('managed_decide', entry, 'approve')['status'], 'expired')
			with self.assertRaises(ValueError):
				self.call('managed_decide', create(), 'execute')
		self.ssh.assert_not_called()
		self.opener.open.assert_not_called()

	def test_changed_enrollment_and_credentials_prevent_execution(self):
		entry = self.ssh_propose()
		self.pi['ssh_alias'] = 'other'
		self.assertEqual(self.approve(entry)['status'], 'conflict')
		entry = self.api_propose()
		self.credentials.write_text(json.dumps({'query': {'sid': 'changed'}}))
		self.assertEqual(self.approve(entry)['status'], 'conflict')
		entry = self.api_propose()
		self.nas['allow_changes'] = []
		self.assertEqual(self.approve(entry)['status'], 'conflict_or_unavailable')
		self.ssh.assert_not_called()
		self.opener.open.assert_not_called()

	def test_execution_is_audited_unverified_and_not_replayable(self):
		def ssh(config, command):
			self.assertEqual(self.saved[-1]['status'], 'executing')
			self.assertEqual(self.events[-1]['status'], 'executing')
			return {'exit_code': 0, 'verified': False}
		self.ssh.side_effect = ssh
		for create in (self.ssh_propose, self.api_propose):
			entry = create()
			result = self.approve(entry)
			self.assertEqual(result['status'], 'manual_review')
			self.assertFalse(result['results']['verified'])
			with self.assertRaises(ValueError):
				self.call('managed_decide', entry, 'approve')
		self.ssh.assert_called_once()
		self.opener.open.assert_called_once()

	def test_transport_failures_are_uncertain_and_never_retried(self):
		self.ssh.side_effect = RuntimeError('SSH failed')
		self.assertEqual(self.approve(self.ssh_propose())['status'], 'manual_review')
		self.opener.open.side_effect = urllib.error.URLError('private-url-with-session')
		result = self.approve(self.api_propose())
		self.assertEqual(result['status'], 'manual_review')
		self.assertTrue(result['results']['transport_error'])
		self.assertNotIn('private-url', json.dumps(result))
		self.ssh.assert_called_once()
		self.opener.open.assert_called_once()

	def test_real_ssh_capture_is_bounded_and_noninteractive(self):
		self.env['SSH_OUTPUT_LIMIT'] = 10
		process = mock.Mock(stdout=io.BytesIO(b'private-output' * 10), stderr=io.BytesIO(b'private-error' * 10))
		process.wait.return_value = 0
		process.poll.return_value = 0
		command = 'printf example; uname -a'
		with mock.patch.object(subprocess, 'Popen', return_value=process) as popen:
			result = self.real_ssh(self.pi, command)
		argv = popen.call_args.args[0]
		self.assertEqual(argv[-3:], ['--', 'pi-ssh', command])
		self.assertIn('StrictHostKeyChecking=yes', argv)
		self.assertEqual(popen.call_args.kwargs['stdin'], subprocess.DEVNULL)
		self.assertFalse(popen.call_args.kwargs.get('shell', False))
		self.assertNotIn('private-output', json.dumps(result))
		for artifact in result['output'].values():
			self.assertEqual(artifact['bytes'], 10)
			self.assertTrue(artifact['truncated'])
			if os.name == 'posix':
				self.assertEqual(stat.S_IMODE(Path(artifact['path']).stat().st_mode), 0o600)

	def test_real_ssh_timeout_kills_local_process_without_retry(self):
		process = mock.Mock(stdout=io.BytesIO(b''), stderr=io.BytesIO(b''))
		process.wait.side_effect = [subprocess.TimeoutExpired('ssh', 60), -9]
		process.poll.return_value = -9
		with mock.patch.object(subprocess, 'Popen', return_value=process) as popen:
			result = self.real_ssh(self.pi, 'uname -a')
		self.assertTrue(result['timed_out'])
		self.assertIsNone(result['exit_code'])
		process.kill.assert_called_once()
		popen.assert_called_once()


if __name__ == '__main__':
	unittest.main()
