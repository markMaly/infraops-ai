import copy
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]


def load_upgrade(version):
	path = ROOT / 'upgrades' / ('upgrade-infraops-v' + version + '.py')
	spec = importlib.util.spec_from_file_location('upgrade_' + version, path)
	module = importlib.util.module_from_spec(spec)
	spec.loader.exec_module(module)
	return module


UPGRADE = load_upgrade('226')

# The installed executor is not in this historical snapshot repository.
# Retain its exact patch anchors while isolating all external side effects.
EXECUTOR_V221 = '''
from pathlib import Path
import json, os, re, secrets, subprocess, time
from threading import RLock
BASE = Path('.')
LOCK = RLock()
SAFE_NAME = re.compile(r'[A-Za-z0-9_.+ -]{1,64}\\Z')
SAFE_COMMENT = re.compile(r'[A-Za-z0-9_.+ :/()-]{0,120}\\Z')
def save(entry): pass
def record(event): pass

def decide(ident,action,source='manual'):
	with LOCK:
		e = entries[ident]
		if e['status'] != 'pending':
			raise ValueError('Not pending')
		e['approval_source']=source; save(e); record(dict(e))
		return e

def dispatch(q):
	op=q['_ui']
	return None
'''.expandtabs(4)


def staged_sources():
	agent = (ROOT / 'source' / 'app.py').read_text(encoding='utf-8')
	executor = EXECUTOR_V221
	for version in ('222', '223', '225', '226'):
		upgrade = load_upgrade(version)
		agent = upgrade.patch_agent(agent)
		executor = upgrade.patch_executor(executor)
	return agent, executor


class StagingTests(unittest.TestCase):
	def test_entire_upgrade_chain_compiles(self):
		agent, executor = staged_sources()
		compile(agent, 'app.py', 'exec')
		compile(executor, 'executor.py', 'exec')
		self.assertIn('"version":"2.26"', agent)
		self.assertIn("NEW_TOOLS['routeros_read']", agent)
		self.assertIn("NEW_TOOLS['propose_routeros_command']", agent)
		self.assertIn("return routeros_command_decide(e, action, source)", executor)
		self.assertIn('ROUTEROS_BRIDGE_FIELDS', executor)

	def test_upgrade_via_separate_v224_is_supported(self):
		agent = (ROOT / 'source' / 'app.py').read_text(encoding='utf-8')
		executor = EXECUTOR_V221
		for version in ('222', '223', '224', '225', '226'):
			upgrade = load_upgrade(version)
			agent = upgrade.patch_agent(agent)
			executor = upgrade.patch_executor(executor)
		compile(agent, 'app.py', 'exec')
		compile(executor, 'executor.py', 'exec')

	def test_rejects_wrong_versions_and_repeat_application(self):
		with self.assertRaises(ValueError):
			UPGRADE.patch_agent((ROOT / 'source' / 'app.py').read_text(encoding='utf-8'))
		with self.assertRaises(ValueError):
			UPGRADE.patch_executor(EXECUTOR_V221)
		agent, executor = staged_sources()
		with self.assertRaises(ValueError):
			UPGRADE.patch_agent(agent)
		with self.assertRaises(ValueError):
			UPGRADE.patch_executor(executor)

	def test_main_stages_private_files_without_overwriting(self):
		agent, executor = staged_sources()
		with tempfile.TemporaryDirectory() as temp:
			base = Path(temp)
			(base / 'agent.py').write_text(agent, encoding='utf-8')
			(base / 'executor.py').write_text(executor, encoding='utf-8')
			args = ['upgrade', str(base / 'agent.py'), str(base / 'executor.py'), str(base / 'out')]
			# Sources are already patched; verify rejection leaves no output directory.
			with mock.patch.object(sys, 'argv', args), self.assertRaises(ValueError):
				UPGRADE.main()
			self.assertFalse((base / 'out').exists())
			with mock.patch.object(UPGRADE, 'patch_agent', return_value=agent), \
					mock.patch.object(UPGRADE, 'patch_executor', return_value=executor), \
					mock.patch.object(sys, 'argv', args):
				UPGRADE.main()
				self.assertEqual((base / 'out' / 'app.py').read_text(encoding='utf-8'), agent)
				self.assertEqual((base / 'out' / 'executor.py').read_text(encoding='utf-8'), executor)
				if os.name == 'posix':
					self.assertEqual(stat.S_IMODE((base / 'out' / 'app.py').stat().st_mode), 0o600)
				with self.assertRaises(FileExistsError):
					UPGRADE.main()

	def test_agent_rpc_and_incident_gating(self):
		tools, functions, requests = [], {}, []
		env = {'NEW_TOOLS': functions, 'device_rpc': lambda q: requests.append(q) or q,
			   'add_tool': lambda *args: tools.append(args)}
		exec(UPGRADE.AGENT, env)
		functions['routeros_read']({'device': 'core', 'path': '/ip/route', 'mode': 'count-only'})
		functions['propose_routeros_command']({'device': 'core', 'command': '/system reboot'})
		self.assertEqual(requests[0]['_ui'], 'routeros_read')
		self.assertEqual(requests[1]['_ui'], 'propose_routeros_command')
		agent, _ = staged_sources()
		import ast
		tree = ast.parse(agent)
		gating = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
					  and node.name == 'incident_read_tool')
		env['TOOLS'] = [{'name': tool[0]} for tool in tools]
		exec(compile(ast.Module(body=[gating], type_ignores=[]), '<gating>', 'exec'), env)
		self.assertTrue(env['incident_read_tool']('routeros_read'))
		self.assertFalse(env['incident_read_tool']('propose_routeros_command'))


class ExecutorTests(unittest.TestCase):
	def setUp(self):
		self.temp = tempfile.TemporaryDirectory()
		self.addCleanup(self.temp.cleanup)
		self.config = {'type': 'routeros', 'ssh_alias': 'core', 'expected_identity': 'Core',
					   'allow_routeros_read': True, 'allow_changes': ['routeros_command']}
		self.configs = {'core': self.config}
		self.events = []
		self.saved = []
		_, executor = staged_sources()
		self.env = {'entries': {}}
		exec(compile(executor, '<executor>', 'exec'), self.env)
		self.env.update(BASE=Path(self.temp.name),
						enrolled_devices=lambda: copy.deepcopy(self.configs),
						save=lambda e: self.saved.append(copy.deepcopy(e)),
						record=lambda e: self.events.append(copy.deepcopy(e)),
						enrolled_ssh=mock.Mock(return_value=(0, 'INFRAOPS-ID:Core')))
		output = Path(self.temp.name) / 'mock.stdout'
		output.write_text('0\n', encoding='utf-8')
		self.runner = mock.Mock(return_value={'exit_code': 0, 'timed_out': False,
											 'output': {'stdout': {'path': str(output), 'bytes': 2}},
											 'verified': False})
		self.env['routeros_cli_run'] = self.runner

	def call(self, name, *args, **kwargs):
		return self.env[name](*args, **kwargs)

	def propose(self, command='/ip firewall filter add chain=forward action=drop'):
		return self.call('routeros_command_propose',
						 {'_ui': 'propose_routeros_command', 'device': 'core', 'command': command})

	def read(self, path='/ip/firewall/filter', mode='detail', **extra):
		return self.call('routeros_read_dispatch',
						 dict({'_ui': 'routeros_read', 'device': 'core', 'path': path, 'mode': mode}, **extra))

	def test_proposal_never_executes_command(self):
		command = ':local x 1;\n/ip address add address=192.0.2.1/24 interface=ether1'
		entry = self.propose(command)
		self.assertEqual(entry['status'], 'pending')
		self.assertEqual(entry['request']['command'], command)
		self.runner.assert_not_called()
		self.assertEqual(self.saved[0], entry)
		self.assertEqual(self.events[0], entry)

	def test_unknown_or_wrong_type_device_rejected(self):
		for config in (None, {'type': 'ssh'}, {'type': 'fibaro'}):
			with self.subTest(config=config):
				self.configs = {} if config is None else {'core': config}
				with self.assertRaises(ValueError):
					self.propose()
				with self.assertRaises(ValueError):
					self.read()
		self.runner.assert_not_called()

	def test_explicit_enrollment_required(self):
		for changes in ([], 'routeros_command', None, ['identity']):
			with self.subTest(changes=changes):
				self.config['allow_changes'] = changes
				with self.assertRaises(ValueError):
					self.propose()
		for flag in (False, None, 'true', 1):
			with self.subTest(flag=flag):
				self.config['allow_routeros_read'] = flag
				with self.assertRaises(ValueError):
					self.read()
		self.runner.assert_not_called()

	def test_identity_mismatch_blocks_read_and_proposal(self):
		self.config['expected_identity'] = 'Other'
		with self.assertRaises(ValueError):
			self.read()
		with self.assertRaises(ValueError):
			self.propose()
		self.runner.assert_not_called()

	def test_arbitrary_cli_commands_are_supported(self):
		for command in ('/ip route add dst-address=192.0.2.0/24 gateway=192.0.2.1',
						'/ip firewall filter remove [find where comment="old"]',
						'/interface disable ether1', '/system reboot',
						'/system reset-configuration no-defaults=yes',
						'/system package update install', '/import file-name=backup.rsc',
						'/export show-sensitive', ':foreach i in=[/interface find] do={ :put $i }'):
			with self.subTest(command=command):
				self.assertEqual(self.propose(command)['request']['command'], command)
		self.runner.assert_not_called()

	def test_invalid_commands_and_extra_fields_rejected(self):
		for command in ('', ' \n', None, 42, 'x\x00', 'x\x1b', 'x\x7f', 'x' * 16385, 'é' * 8193):
			with self.subTest(command=repr(command)[:60]), self.assertRaises(ValueError):
				self.propose(command)
		with self.assertRaises(ValueError):
			self.call('routeros_command_propose',
					  {'_ui': 'propose_routeros_command', 'device': 'core', 'command': '/log print', 'apply': True})

	def test_supported_read_modes_and_paths(self):
		for path in ('/ip/firewall/filter', '/interface/wifi', '/routing/bgp/session', '/ipv6/route'):
			for mode in ('detail', 'terse', 'stats', 'count-only'):
				with self.subTest(path=path, mode=mode):
					result = self.read(path, mode)
					self.assertTrue(result['live_read'])
					command = self.runner.call_args.args[1]
					self.assertTrue(command.endswith(path + '/print ' + mode + ' without-paging'))
					self.assertTrue(command.startswith(':if ([/system identity get name] != "Core")'))

	def test_read_injection_rejected(self):
		for path in ('/ip route', '/ip/route; /system/reboot', '/ip/route\n/system/reboot',
					 '/ip/route [find]', '/ip/route"', '/ip/$menu', '/ip/route/',
					 '//ip/route', 'ip/route', '/', '/ip/' + 'a' * 256, None):
			with self.subTest(path=path), self.assertRaises(ValueError):
				self.read(path)
		for mode in ('detail; /system reboot', 'follow', [], None):
			with self.subTest(mode=mode), self.assertRaises(ValueError):
				self.read(mode=mode)
		with self.assertRaises(ValueError):
			self.read(command='/system reboot')
		self.runner.assert_not_called()

	def test_numeric_count_only_is_returned(self):
		output = Path(self.temp.name) / 'count.stdout'
		for text, expected in (('123\r\n', 123), ('password=secret', None), ('9' * 65, None)):
			with self.subTest(text=text):
				output.write_text(text)
				self.runner.return_value = {'exit_code': 0, 'timed_out': False,
											'output': {'stdout': {'path': str(output)}}}
				result = self.read(mode='count-only')
				self.assertEqual(result.get('count'), expected)
				self.assertNotIn('secret', json.dumps(result))

	def test_approval_is_always_manual(self):
		entry = self.propose()
		for source in ('auto', 'auto_chat', 'incident'):
			with self.subTest(source=source), self.assertRaises(ValueError):
				self.call('routeros_command_decide', entry, 'approve', source)
		with self.assertRaises(ValueError):
			self.call('routeros_command_decide', entry, 'execute')
		self.runner.assert_not_called()

	def test_rejection_and_expiration_do_not_execute(self):
		for action, old, expected in (('reject', False, 'rejected'), ('approve', True, 'expired')):
			with self.subTest(action=action):
				entry = self.propose()
				if old:
					entry['created'] -= 601
				result = self.call('routeros_command_decide', entry, action)
				self.assertEqual(result['status'], expected)
		self.runner.assert_not_called()

	def test_changed_enrollment_or_identity_prevents_execution(self):
		for change in ('registry', 'identity', 'permission'):
			with self.subTest(change=change):
				self.setUp_identity()
				entry = self.propose()
				if change == 'registry':
					self.config['ssh_alias'] = 'different'
				elif change == 'identity':
					self.env['enrolled_ssh'].return_value = (0, 'INFRAOPS-ID:Other')
				else:
					self.config['allow_changes'] = []
				result = self.call('routeros_command_decide', entry, 'approve')
				self.assertIn(result['status'], ('conflict', 'conflict_or_unavailable'))
		self.runner.assert_not_called()

	def setUp_identity(self):
		self.config.update(ssh_alias='core', allow_changes=['routeros_command'])
		self.env['enrolled_ssh'].return_value = (0, 'INFRAOPS-ID:Core')

	def test_execution_is_saved_before_ssh_and_cannot_replay(self):
		entry = self.propose('/system reboot')

		def run(config, command):
			self.assertEqual(self.saved[-1]['status'], 'executing')
			self.assertEqual(self.events[-1]['status'], 'executing')
			self.assertTrue(command.endswith('/system reboot'))
			return {'exit_code': 0, 'timed_out': False, 'output': {}, 'verified': False}

		self.runner.side_effect = run
		self.env['entries'][entry['id']] = entry
		result = self.call('decide', entry['id'], 'approve')
		self.assertEqual(result['status'], 'manual_review')
		self.assertFalse(result['results']['verified'])
		with self.assertRaises(ValueError):
			self.call('routeros_command_decide', entry, 'approve')
		self.runner.assert_called_once()

	def test_transport_error_or_timeout_never_claims_success(self):
		for outcome in (RuntimeError('connection failed'),
						{'exit_code': 255, 'timed_out': False, 'output': {}, 'verified': False},
						{'exit_code': None, 'timed_out': True, 'output': {}, 'verified': False}):
			with self.subTest(outcome=outcome):
				self.runner.side_effect = outcome if isinstance(outcome, Exception) else None
				if isinstance(outcome, dict):
					self.runner.return_value = outcome
				entry = self.propose()
				self.assertEqual(self.call('routeros_command_decide', entry, 'approve')['status'], 'manual_review')

	def test_rpc_dispatch(self):
		result = self.call('dispatch', {'_ui': 'propose_routeros_command', 'device': 'core', 'command': '/log print'})
		self.assertEqual(result['kind'], 'routeros_command')
		result = self.call('dispatch', {'_ui': 'routeros_read', 'device': 'core', 'path': '/ip/route', 'mode': 'stats'})
		self.assertTrue(result['live_read'])

	def test_file_backed_runner_keeps_stdout_and_stderr_out_of_rpc(self):
		# Execute the real runner with SSH mocked, including Windows-compatible ownership checks.
		real_env = dict(self.env)
		exec(UPGRADE.EXECUTOR, real_env)
		private = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0)

		def ssh(argv, **kwargs):
			self.assertIn('StrictHostKeyChecking=yes', argv)
			self.assertEqual(argv[-3:], ['--', 'core', '/export show-sensitive'])
			self.assertEqual(kwargs['stdin'], subprocess.DEVNULL)
			kwargs['stdout'].write(b'password=secret\n' * 400)
			kwargs['stderr'].write(b'secret error\n')
			return types.SimpleNamespace(returncode=1)

		with mock.patch.object(os, 'geteuid', return_value=0, create=True), \
				mock.patch.object(Path, 'lstat', return_value=private), \
				mock.patch.object(subprocess, 'run', side_effect=ssh):
			result = real_env['routeros_cli_run'](self.config, '/export show-sensitive')
		self.assertEqual(result['exit_code'], 1)
		self.assertGreater(result['output']['stdout']['bytes'], 2000)
		self.assertNotIn('secret', json.dumps(result))
		self.assertIn('password=secret', Path(result['output']['stdout']['path']).read_text())
		if os.name == 'posix':
			for artifact in result['output'].values():
				self.assertEqual(stat.S_IMODE(Path(artifact['path']).stat().st_mode), 0o600)

	def test_file_backed_timeout_preserves_local_artifacts(self):
		real_env = dict(self.env)
		exec(UPGRADE.EXECUTOR, real_env)
		private = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0)
		with mock.patch.object(os, 'geteuid', return_value=0, create=True), \
				mock.patch.object(Path, 'lstat', return_value=private), \
				mock.patch.object(subprocess, 'run', side_effect=subprocess.TimeoutExpired('ssh', 60)):
			result = real_env['routeros_cli_run'](self.config, '/system reboot')
		self.assertTrue(result['timed_out'])
		self.assertIsNone(result['exit_code'])
		for artifact in result['output'].values():
			self.assertTrue(Path(artifact['path']).exists())

	def test_insecure_output_directory_is_rejected(self):
		real_env = dict(self.env)
		exec(UPGRADE.EXECUTOR, real_env)
		for mode, uid in ((stat.S_IFDIR | 0o755, 0), (stat.S_IFDIR | 0o700, 1),
						  (stat.S_IFLNK | 0o700, 0)):
			with self.subTest(mode=mode, uid=uid), \
					mock.patch.object(os, 'geteuid', return_value=0, create=True), \
					mock.patch.object(Path, 'lstat', return_value=types.SimpleNamespace(st_mode=mode, st_uid=uid)), \
					mock.patch.object(subprocess, 'run') as ssh, self.assertRaises(ValueError):
				real_env['routeros_cli_run'](self.config, '/log print')
			ssh.assert_not_called()


if __name__ == '__main__':
	unittest.main()
