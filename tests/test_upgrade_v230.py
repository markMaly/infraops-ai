import ast
import copy
import hashlib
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

import test_upgrade_v226 as v226
import test_upgrade_v227 as v227
import test_upgrade_v228 as v228
import test_upgrade_v229 as v229


UPGRADE = v226.load_upgrade('230')


def sources_v230():
	agent, executor = v229.sources_v229()
	return UPGRADE.patch_agent(agent), UPGRADE.patch_executor(executor)


class HC3CompatibilityTests(v227.HC3Tests):
	@classmethod
	def setUpClass(cls):
		_, cls.executor = sources_v230()


class SSHQNAPCompatibilityTests(v228.ManagedTests):
	@classmethod
	def setUpClass(cls):
		_, cls.source = sources_v230()


class TechnitiumCompatibilityTests(v229.TechnitiumTests):
	@classmethod
	def setUpClass(cls):
		_, cls.source = sources_v230()


class StagingTests(unittest.TestCase):
	def test_chain_compiles_and_repeated_or_wrong_upgrade_is_rejected(self):
		agent, executor = sources_v230()
		compile(agent, 'app.py', 'exec')
		compile(executor, 'executor.py', 'exec')
		self.assertIn('"version":"2.30"', agent)
		for name in ('managed_command_run', 'managed_ssh_run', 'ubuntu_context', 'technitium_rest_call', 'routeros_cli_run'):
			self.assertIn('def ' + name + '(', executor)
		with self.assertRaises(ValueError):
			UPGRADE.patch_agent(agent)
		with self.assertRaises(ValueError):
			UPGRADE.patch_executor(executor)
		with self.assertRaises(ValueError):
			UPGRADE.patch_executor(v226.EXECUTOR_V221)

	def test_real_main_stages_private_outputs_without_overwriting(self):
		agent, executor = v229.sources_v229()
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

	def test_tools_and_incident_gating(self):
		tools, calls = [], []
		env = {'NEW_TOOLS': {}, 'device_rpc': lambda q: calls.append(q) or q,
			   'add_tool': lambda *a: tools.append(a)}
		exec(v228.UPGRADE.AGENT, env)
		exec(UPGRADE.AGENT, env)
		for name in ('ubuntu_read', 'propose_ubuntu_command'):
			env['NEW_TOOLS'][name]({'_ui': 'spoofed', 'device': 'ubuntu-local'})
			self.assertEqual(calls[-1]['_ui'], name)
		agent, _ = sources_v230()
		node = next(n for n in ast.parse(agent).body if isinstance(n, ast.FunctionDef)
					and n.name == 'incident_read_tool')
		env['TOOLS'] = [{'name': tool[0]} for tool in tools]
		exec(compile(ast.Module(body=[node], type_ignores=[]), '<gating>', 'exec'), env)
		self.assertTrue(env['incident_read_tool']('ubuntu_read'))
		self.assertFalse(env['incident_read_tool']('propose_ubuntu_command'))


class UbuntuTests(unittest.TestCase):
	@classmethod
	def setUpClass(cls):
		_, cls.source = sources_v230()

	def setUp(self):
		self.temp = tempfile.TemporaryDirectory()
		self.addCleanup(self.temp.cleanup)
		self.base = Path(self.temp.name)
		self.identity = {'transport': 'local', 'os_id': 'ubuntu', 'euid': 1000,
						 'machine_id_sha256': hashlib.sha256(('a' * 32).encode()).hexdigest()}
		self.local = {'type': 'ubuntu', 'transport': 'local', 'allow_local_execution': True,
					  'expected_machine_id_sha256': self.identity['machine_id_sha256'],
					  'allow_ubuntu_read': True, 'ubuntu_read_commands': {'uptime': 'uptime', 'disk': 'df -h'},
					  'allow_changes': ['ubuntu_command']}
		self.remote = {'type': 'ubuntu', 'transport': 'ssh', 'ssh_alias': 'ubuntu-ssh',
					   'allow_ubuntu_read': True, 'ubuntu_read_commands': {'uptime': 'uptime'},
					   'allow_changes': ['ubuntu_command']}
		self.configs = {'ubuntu-local': self.local, 'ubuntu-ssh': self.remote}
		self.saved, self.events = [], []
		self.env = {'entries': {}}
		exec(compile(self.source, '<executor>', 'exec'), self.env)
		self.real_identity = self.env['ubuntu_local_identity']
		self.real_engine = self.env['managed_command_run']
		self.env.update(BASE=self.base, enrolled_devices=lambda: copy.deepcopy(self.configs),
						save=lambda e: self.saved.append(copy.deepcopy(e)),
						record=lambda e: self.events.append(copy.deepcopy(e)), hc3_private_path=mock.Mock(),
						ubuntu_local_identity=mock.Mock(side_effect=lambda: dict(self.identity)))
		self.engine = mock.Mock(side_effect=lambda *a, **k: {'exit_code': 0, 'timed_out': False, 'verified': False, 'output': {}})
		self.ssh = mock.Mock(side_effect=lambda *a, **k: {'exit_code': 0, 'timed_out': False, 'verified': False, 'output': {}})
		self.env['managed_command_run'] = self.engine
		self.env['managed_ssh_run'] = self.ssh

	def call(self, name, *args, **kwargs):
		return self.env[name](*args, **kwargs)

	def propose(self, device='ubuntu-local', command='uname -a'):
		return self.call('dispatch', {'_ui': 'propose_ubuntu_command', 'device': device, 'command': command})

	def read(self, device='ubuntu-local', operation='uptime'):
		return self.call('dispatch', {'_ui': 'ubuntu_read', 'device': device, 'operation': operation})

	def approve(self, entry):
		self.env['entries'][entry['id']] = entry
		return self.call('decide', entry['id'], 'approve')

	def test_arbitrary_commands_only_create_exact_manual_proposals(self):
		for device in ('ubuntu-local', 'ubuntu-ssh'):
			for command in ('uname -a', 'sudo -n systemctl restart example.service',
							'sudo -n apt-get update', 'printf example;\nls /tmp',
							'touch /tmp/operator-approved-example', 'ip address show', 'lsblk'):
				with self.subTest(device=device, command=command):
					entry = self.propose(device, command)
					self.assertEqual(entry['status'], 'pending')
					self.assertEqual(entry['request']['command'], command)
					self.assertEqual(entry['request']['transport'], self.configs[device]['transport'])
		self.engine.assert_not_called()
		self.ssh.assert_not_called()

	def test_named_read_commands_and_transport_routing(self):
		self.read()
		self.assertEqual(self.engine.call_args.args[0], ['/bin/bash', '--noprofile', '--norc', '-c', 'uptime'])
		self.assertEqual(self.engine.call_args.args[1], 'ubuntu-local-output')
		self.assertTrue(self.engine.call_args.kwargs['local'])
		self.read('ubuntu-ssh')
		self.assertEqual(self.ssh.call_args.args[1], 'uptime')
		for operation in ('uptime; reboot', 'unknown', []):
			with self.assertRaises(ValueError):
				self.read(operation=operation)
		with self.assertRaises(ValueError):
			self.call('dispatch', {'_ui': 'ubuntu_read', 'device': 'ubuntu-local', 'operation': 'uptime', 'command': 'other'})
		self.engine.assert_called_once()
		self.ssh.assert_called_once()

	def test_explicit_permissions_and_transport_required(self):
		for field, value in (('allow_local_execution', False), ('allow_local_execution', 1),
							 ('transport', None), ('transport', 'automatic'),
							 ('expected_machine_id_sha256', ''), ('expected_machine_id_sha256', '0' * 64)):
			original = dict(self.local)
			self.local[field] = value
			with self.subTest(field=field), self.assertRaises(ValueError):
				self.propose()
			self.local.clear()
			self.local.update(original)
		self.local['allow_changes'] = []
		with self.assertRaises(ValueError):
			self.propose()
		self.local['allow_ubuntu_read'] = 'true'
		with self.assertRaises(ValueError):
			self.read()
		self.remote['ssh_alias'] = '-bad'
		with self.assertRaises(ValueError):
			self.propose('ubuntu-ssh')
		self.remote['type'] = 'qnap'
		with self.assertRaises(ValueError):
			self.propose('ubuntu-ssh')
		self.engine.assert_not_called()
		self.ssh.assert_not_called()

	def test_invalid_commands_rejected_before_execution(self):
		for command in ('', ' ', None, 1, 'a\x00', 'a\x1b', 'a\x7f', 'x' * 16385):
			with self.subTest(command=repr(command)[:50]), self.assertRaises(ValueError):
				self.propose(command=command)
		self.engine.assert_not_called()

	def test_identity_helper_checks_ubuntu_and_hashes_machine_id(self):
		def read_text(path, **kwargs):
			return 'ID="ubuntu"\nVERSION_ID="24.04"\n' if path.name == 'os-release' else 'A' * 32 + '\n'
		with mock.patch.object(self.env['ubuntu_sys'], 'platform', 'linux'), \
				mock.patch.object(Path, 'read_text', autospec=True, side_effect=read_text), \
				mock.patch.object(os, 'geteuid', return_value=1000, create=True):
			observed = self.real_identity()
		self.assertEqual(observed, self.identity)
		self.assertNotIn('a' * 32, json.dumps(observed))
		with mock.patch.object(self.env['ubuntu_sys'], 'platform', 'win32'), self.assertRaises(ValueError):
			self.real_identity()
		for release in ('ID=debian', 'ID=alpine', ''):
			with mock.patch.object(self.env['ubuntu_sys'], 'platform', 'linux'), \
					mock.patch.object(Path, 'read_text', return_value=release), self.assertRaises(ValueError):
				self.real_identity()

	def test_local_identity_or_privilege_change_blocks_approval(self):
		entry = self.propose()
		self.identity['euid'] = 0
		self.assertEqual(self.approve(entry)['status'], 'conflict')
		entry = self.propose()
		self.identity['machine_id_sha256'] = '0' * 64
		self.assertEqual(self.approve(entry)['status'], 'conflict_or_unavailable')
		self.engine.assert_not_called()

	def test_changed_enrollment_and_transport_prevent_execution(self):
		entry = self.propose('ubuntu-ssh')
		self.remote['ssh_alias'] = 'other-ssh'
		self.assertEqual(self.approve(entry)['status'], 'conflict')
		entry = self.propose()
		self.local['transport'] = 'ssh'
		self.local['ssh_alias'] = 'other-ssh'
		self.assertEqual(self.approve(entry)['status'], 'conflict')
		self.engine.assert_not_called()
		self.ssh.assert_not_called()

	def test_manual_approval_only_expiration_rejection_and_replay(self):
		for source in ('auto', 'auto_chat', 'incident'):
			with self.assertRaises(ValueError):
				self.call('ubuntu_command_decide', self.propose(), 'approve', source)
		entry = self.propose()
		self.assertEqual(self.call('ubuntu_command_decide', entry, 'reject')['status'], 'rejected')
		entry = self.propose()
		entry['created'] -= 601
		self.assertEqual(self.approve(entry)['status'], 'expired')
		with self.assertRaises(ValueError):
			self.call('ubuntu_command_decide', entry, 'approve')
		self.engine.assert_not_called()
		self.ssh.assert_not_called()

	def test_attempt_is_audited_before_execution_and_never_verified(self):
		def execute(*args, **kwargs):
			self.assertEqual(self.saved[-1]['status'], 'executing')
			self.assertEqual(self.events[-1]['status'], 'executing')
			return {'exit_code': 0, 'verified': False, 'output': {}}
		self.engine.side_effect = execute
		self.ssh.side_effect = execute
		for device in ('ubuntu-local', 'ubuntu-ssh'):
			entry = self.propose(device)
			result = self.approve(entry)
			self.assertEqual(result['status'], 'manual_review')
			self.assertFalse(result['results']['verified'])
			with self.assertRaises(ValueError):
				self.call('ubuntu_command_decide', entry, 'approve')
		self.engine.assert_called_once()
		self.ssh.assert_called_once()

	def test_failed_or_uncertain_execution_is_not_retried(self):
		self.engine.side_effect = RuntimeError('execution failed')
		self.assertEqual(self.approve(self.propose())['status'], 'manual_review')
		self.engine.assert_called_once()
		self.ssh.side_effect = RuntimeError('SSH unavailable')
		self.assertEqual(self.approve(self.propose('ubuntu-ssh'))['status'], 'manual_review')
		self.ssh.assert_called_once()

	def test_local_runner_has_minimal_environment_bounded_capture_and_process_group(self):
		self.env['SSH_OUTPUT_LIMIT'] = 10
		process = mock.Mock(pid=424242, stdout=io.BytesIO(b'private-output' * 20), stderr=io.BytesIO(b'private-error' * 20))
		process.wait.return_value = 0
		process.poll.return_value = 0
		argv = ['/bin/bash', '--noprofile', '--norc', '-c', 'printf example']
		with mock.patch.object(subprocess, 'Popen', return_value=process) as popen, \
				mock.patch.object(os, 'killpg', create=True) as killpg, \
				mock.patch.object(self.env['ubuntu_signal'], 'SIGKILL', 9, create=True):
			result = self.real_engine(argv, 'ubuntu-local-output', local=True)
		self.assertEqual(popen.call_args.args[0], argv)
		options = popen.call_args.kwargs
		self.assertTrue(options['start_new_session'])
		self.assertEqual(options['cwd'], '/')
		self.assertEqual(options['stdin'], subprocess.DEVNULL)
		self.assertEqual(set(options['env']), {'PATH', 'HOME', 'LANG', 'LC_ALL'})
		self.assertNotIn('BASH_ENV', options['env'])
		self.assertFalse(options.get('shell', False))
		killpg.assert_called_once_with(424242, 9)
		process.kill.assert_not_called()
		self.assertNotIn('private-output', json.dumps(result))
		for artifact in result['output'].values():
			self.assertEqual(artifact['bytes'], 10)
			self.assertTrue(artifact['truncated'])

	def test_local_timeout_kills_command_group_without_retry(self):
		process = mock.Mock(pid=424242, stdout=io.BytesIO(b''), stderr=io.BytesIO(b''))
		process.wait.side_effect = [subprocess.TimeoutExpired('bash', 60), -9]
		process.poll.return_value = -9
		with mock.patch.object(subprocess, 'Popen', return_value=process) as popen, \
				mock.patch.object(os, 'killpg', create=True) as killpg, \
				mock.patch.object(self.env['ubuntu_signal'], 'SIGKILL', 9, create=True):
			result = self.real_engine(['/bin/bash', '-c', 'example'], 'ubuntu-local-output', local=True)
		self.assertTrue(result['timed_out'])
		self.assertIsNone(result['exit_code'])
		killpg.assert_called_once_with(424242, 9)
		popen.assert_called_once()


if __name__ == '__main__':
	unittest.main()
