import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sqlite3
import tarfile
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('infraops_deploy', ROOT / 'scripts' / 'deploy.py')
DEPLOY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DEPLOY)
MANIFEST = json.loads((ROOT / 'deploy' / 'manifest.json').read_text(encoding='utf-8'))


def agent(version):
	return ('HEALTH = ' + repr(json.dumps({'status': 'ok', 'version': version})) + '\n').encode()


class DeploymentTests(unittest.TestCase):
	def setUp(self):
		self.temp = tempfile.TemporaryDirectory()
		self.addCleanup(self.temp.cleanup)
		self.base = Path(self.temp.name)
		self.repo = self.base / 'repo'
		self.repo.mkdir()
		self.git('init')
		self.git('config', 'user.email', 'test@example.invalid')
		self.git('config', 'user.name', 'Test')
		(self.repo / 'deploy').mkdir()
		(self.repo / 'deploy' / 'manifest.json').write_text(json.dumps(MANIFEST), encoding='utf-8')
		self.commit()
		self.config = dict(DEPLOY.EXAMPLE)
		for key in ('agent_path', 'executor_path', 'state_path', 'backup_root'):
			self.config[key] = str(self.base / key)
		database=self.base/'history.db'
		with sqlite3.connect(database) as db:
			db.execute('CREATE TABLE evidence (id INTEGER PRIMARY KEY)')
			db.execute('INSERT INTO evidence VALUES (1)')
			# Legitimate V2.33 uninitialized settings (table present, zero rows).
			db.execute('CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)')
		self.config['database_paths']=[str(database)]
		ledger=self.base/'operations.jsonl'
		ledger.write_text('{"status":"executed"}\n')
		ledger.chmod(0o600)
		self.config['executor_ledger_paths']=[str(ledger)]
		self.config['quiescence_targets']=[{'kind':'docker','id':'a'*64}]
		self.config['process_identity'] = {
			'agent': {'kind': 'systemd', 'unit': 'infraops-agent.service'},
			'executor': {'kind': 'systemd', 'unit': 'infraops-executor.service'},
		}
		patcher=mock.patch.object(DEPLOY,'observe_quiescence')
		self.quiescence=patcher.start()
		self.addCleanup(patcher.stop)
		# Fixtures enroll a synthetic docker quiescence id without a live engine.
		disable_patcher=mock.patch.object(DEPLOY,'disable_docker_restarts_for_quiescence',return_value=[])
		restore_patcher=mock.patch.object(DEPLOY,'restore_docker_permanent_restart_policies',return_value=[])
		disable_patcher.start()
		restore_patcher.start()
		self.addCleanup(disable_patcher.stop)
		self.addCleanup(restore_patcher.stop)
		# Unit fixtures do not ship a host production.config; bind/verify are
		# covered by dedicated production_runtime_profile tests.
		bind_patcher=mock.patch.object(
			DEPLOY,
			'bind_production_runtime_profile',
			return_value={
				'production_config_path': '/root/infraops-production.config.json',
				'operating_mode': 'shadow',
				'agent_env': {'action': 'unchanged'},
				'agent_env_file': '/etc/infraops/agent.env',
				'physical_writes_authorized': False,
			},
		)
		verify_patcher=mock.patch.object(
			DEPLOY,
			'verify_production_runtime_profile',
			return_value={
				'status': 'PASS',
				'failures': [],
				'acceptance': {
					'SHADOW_MODE_ENFORCED': True,
					'PHYSICAL_WRITES_BLOCKED': True,
					'CLOUD_ONLY_AI_READY': True,
					'PRODUCTION_PROFILE_APPLIED': True,
				},
			},
		)
		bind_patcher.start()
		verify_patcher.start()
		self.addCleanup(bind_patcher.stop)
		self.addCleanup(verify_patcher.stop)
		self.config['command_cwd'] = str(self.base)
		self.config['stop_commands'] = [['true', 'stop']]
		self.config['start_commands'] = [['true', 'start']]
		Path(self.config['agent_path']).write_bytes(agent('2.30'))
		Path(self.config['executor_path']).write_bytes(b'original = True\n')

	def git(self, *args):
		return subprocess.run(['git', '-C', str(self.repo), *args], check=True,
							  stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout

	def commit(self):
		self.git('add', '.')
		self.git('commit', '-m', 'fixture')
		return self.git('rev-parse', 'HEAD').decode().strip()

	def plan(self):
		return DEPLOY.make_plan(self.repo, self.config, 'HEAD')

	def ledger(self, commit):
		state = {'commit': commit, 'hashes': {key: DEPLOY.digest(value) for key, value in DEPLOY.installed_sources(self.config).items()}}
		path = Path(self.config['state_path'])
		path.write_text(json.dumps(state), encoding='utf-8')
		path.chmod(0o600)

	def test_explicit_route_and_no_downgrades(self):
		self.assertEqual(MANIFEST['latest'], '2.38.1')
		self.assertEqual(
			[x['version'] for x in DEPLOY.upgrade_route(MANIFEST, '2.29')],
			['2.30', '2.31', '2.32', '2.33', '2.34', '2.35', '2.36', '2.37', '2.38', '2.38.1'],
		)
		self.assertEqual(
			[x['script'] for x in DEPLOY.upgrade_route(MANIFEST, '2.37')],
			['upgrades/upgrade-infraops-v238.py', 'upgrades/upgrade-infraops-v2381.py'],
		)
		self.assertEqual(
			[x['version'] for x in DEPLOY.upgrade_route(MANIFEST, '2.38')],
			['2.38.1'],
		)
		self.assertEqual(DEPLOY.upgrade_route(MANIFEST, MANIFEST['latest']), [])
		self.assertEqual(DEPLOY.upgrade_route(MANIFEST, '2.21')[-1]['version'], MANIFEST['latest'])
		# No downgrade / unknown hops — upgrade_route never walks backwards.
		for value in ('2.39', '2.20', 'unknown'):
			with self.assertRaises(ValueError):
				DEPLOY.upgrade_route(MANIFEST, value)

	def test_cycle_rejected(self):
		with self.assertRaises(ValueError):
			DEPLOY.upgrade_route({'schema': 1, 'latest': '2.31', 'upgrades': [{'from': ['2.30'], 'version': '2.30', 'script': 'upgrades/upgrade-infraops-v230.py'}]}, '2.30')

	def test_preview_pins_commit_without_executing_candidate(self):
		with mock.patch.object(DEPLOY, 'prepare', side_effect=AssertionError('candidate code executed')):
			plan = self.plan()
		self.assertEqual(plan['commit'], self.git('rev-parse', 'HEAD').decode().strip())
		self.assertEqual(plan['route'][0]['version'], '2.31')
		self.assertTrue(plan['pending'])
		self.assertFalse(Path(self.config['backup_root']).exists())
		self.assertFalse(Path(self.config['state_path']).exists())

	def test_uncommitted_manifest_is_ignored(self):
		(self.repo / 'deploy' / 'manifest.json').write_text('{}', encoding='utf-8')
		self.assertEqual(self.plan()['target'], MANIFEST['latest'])

	def test_installed_drift_is_rejected(self):
		self.ledger(self.plan()['commit'])
		Path(self.config['executor_path']).write_bytes(b'edited = True\n')
		with self.assertRaisesRegex(ValueError, 'drift'):
			self.plan()

	def test_latest_adoption_requires_an_explicit_refresh(self):
		Path(self.config['agent_path']).write_bytes(agent(MANIFEST['latest']))
		with self.assertRaisesRegex(ValueError, 'No supported refresh route'):
			self.plan()

	def test_older_runtime_changes_require_new_upgrade(self):
		Path(self.config['agent_path']).write_bytes(agent(MANIFEST['latest']))
		self.ledger(self.git('rev-parse','HEAD').decode().strip())
		(self.repo / 'source').mkdir()
		(self.repo / 'source' / 'app.py').write_text('do_not_copy = True\n', encoding='utf-8')
		self.commit()
		with self.assertRaisesRegex(ValueError, 'new upgrade version'):
			self.plan()

	def test_same_commit_is_noop_and_ui_change_requires_upgrade(self):
		Path(self.config['agent_path']).write_bytes(agent(MANIFEST['latest']))
		self.ledger(self.git('rev-parse','HEAD').decode().strip())
		self.assertFalse(self.plan()['pending'])
		(self.repo / 'ui').mkdir()
		(self.repo / 'ui' / 'index.html').write_text('<html></html>', encoding='utf-8')
		self.commit()
		with self.assertRaisesRegex(ValueError, 'new upgrade version'):
			self.plan()

	def test_config_rejects_placeholders_shell_strings_and_remote_health(self):
		path = self.base / 'config.json'
		for change in ({'agent_path': '/REPLACE/app.py'}, {'stop_commands': ['systemctl stop app']}, {'health_url': 'https://example.invalid/health'}):
			path.write_text(json.dumps({**self.config, **change}), encoding='utf-8')
			path.chmod(0o600)
			with self.assertRaises(ValueError):
				DEPLOY.load_config(path)

	def test_ast_version_detection_never_executes(self):
		self.assertEqual(DEPLOY.application_version(agent('2.30') + b'raise RuntimeError("never run")\n'), '2.30')
		with self.assertRaises(ValueError):
			DEPLOY.application_version(b'x = 1\n')

	def test_archive_rejects_links_and_traversal(self):
		for name, kind in [('../escape', tarfile.REGTYPE), ('link', tarfile.SYMTYPE)]:
			stream = io.BytesIO()
			with tarfile.open(fileobj=stream, mode='w') as archive:
				item = tarfile.TarInfo(name)
				item.type = kind
				archive.addfile(item)
			with mock.patch.object(DEPLOY, 'git', return_value=stream.getvalue()):
				with self.assertRaises(ValueError):
					DEPLOY.materialize(self.repo, 'fake', self.base / 'snapshot')

	def test_install_writes_sources_backup_and_ledger(self):
		plan = self.plan()
		sources = {'agent_path': agent('2.31'), 'executor_path': b'updated = True\n'}
		with mock.patch.object(DEPLOY, 'lifecycle') as lifecycle, mock.patch.object(DEPLOY, 'check_health'), mock.patch.object(DEPLOY, 'check_production_readiness'):
			backup = DEPLOY.install(self.config, plan, sources)
		self.assertEqual(Path(self.config['agent_path']).read_bytes(), sources['agent_path'])
		self.assertEqual((backup / 'agent_path.bak').read_bytes(), agent('2.30'))
		manifest=json.loads((backup/'deployment.json').read_text())
		self.assertEqual(len(manifest['database_backups']),1)
		with sqlite3.connect(backup/manifest['database_backups'][0]['file']) as db:
			self.assertEqual(db.execute('SELECT id FROM evidence').fetchall(),[(1,)])
		self.assertEqual(json.loads(Path(self.config['state_path']).read_text())['commit'], plan['commit'])
		self.assertEqual([c.args[1] for c in lifecycle.call_args_list], ['stop_commands', 'start_commands'])

	def test_health_failure_preserves_candidate_and_prior_ledger(self):
		plan = self.plan()
		self.ledger(plan['commit'])
		before = Path(self.config['state_path']).read_bytes()
		original = DEPLOY.installed_sources(self.config)
		sources = {'agent_path': agent('2.31'), 'executor_path': b'updated = True\n'}
		with mock.patch.object(DEPLOY, 'lifecycle') as lifecycle, mock.patch.object(DEPLOY, 'check_health', side_effect=RuntimeError('bad health')) as health, mock.patch.object(DEPLOY, 'check_production_readiness'):
			with self.assertRaisesRegex(RuntimeError, 'database compatibility'):
				DEPLOY.install(self.config, plan, sources)
		self.assertEqual(DEPLOY.installed_sources(self.config), sources)
		self.assertEqual([x.args[1] for x in lifecycle.call_args_list],['stop_commands','start_commands','stop_commands'])
		health.assert_called_once()
		self.assertTrue(json.loads(DEPLOY.pending_path(self.config).read_text())['candidate_start_attempted'])
		self.assertEqual(Path(self.config['state_path']).read_bytes(), before)

	def test_rollback_failure_is_not_reported_as_success(self):
		with mock.patch.object(DEPLOY, 'lifecycle'), mock.patch.object(DEPLOY, 'check_health', side_effect=RuntimeError('offline')), mock.patch.object(DEPLOY, 'check_production_readiness'):
			with self.assertRaisesRegex(RuntimeError, 'rollback incomplete'):
				DEPLOY.install(self.config, self.plan(), {'agent_path': agent('2.31'), 'executor_path': b'x=1\n'})

	def test_drift_between_preview_and_install_stops_before_services(self):
		plan = self.plan()
		Path(self.config['executor_path']).write_bytes(b'changed=1\n')
		with mock.patch.object(DEPLOY, 'lifecycle') as lifecycle:
			with self.assertRaisesRegex(ValueError, 'changed after preview'):
				DEPLOY.install(self.config, plan, {})
			lifecycle.assert_not_called()

	def test_post_write_hash_mismatch_blocks_start(self):
		plan = self.plan()
		sources = {'agent_path': agent('2.31'), 'executor_path': b'updated = True\n'}
		real_write = DEPLOY.atomic_write
		tampered = {'done': False}
		seen = []

		def write_then_tamper(path, data, metadata=None):
			real_write(path, data, metadata)
			agent_path = Path(self.config['agent_path'])
			executor_path = Path(self.config['executor_path'])
			# One-shot tamper only for the candidate executor write.
			if (
				not tampered['done']
				and path == executor_path
				and data == sources['executor_path']
				and agent_path.read_bytes() == sources['agent_path']
			):
				agent_path.write_bytes(b'tampered')
				tampered['done'] = True

		def track_lifecycle(config, key):
			seen.append(key)

		with mock.patch.object(DEPLOY, 'lifecycle', side_effect=track_lifecycle), mock.patch.object(
			DEPLOY, 'atomic_write', side_effect=write_then_tamper
		), mock.patch.object(DEPLOY, 'check_health'), mock.patch.object(DEPLOY, 'check_production_readiness'):
			with self.assertRaisesRegex(RuntimeError, 'Candidate hash mismatch'):
				DEPLOY.install(self.config, plan, sources)
		self.assertTrue(tampered['done'])
		self.assertEqual(seen[0], 'stop_commands')
		# Originals restored after failed candidate write (before start).
		self.assertEqual(Path(self.config['agent_path']).read_bytes(), agent('2.30'))

	def test_prepare_failure_cannot_stop_services(self):
		with mock.patch.object(DEPLOY, 'materialize'), mock.patch.object(DEPLOY, 'run', side_effect=RuntimeError('test failure')), mock.patch.object(DEPLOY, 'lifecycle') as lifecycle:
			with self.assertRaisesRegex(RuntimeError, 'test failure'):
				DEPLOY.prepare(self.repo, self.config, self.plan(), self.base)
			lifecycle.assert_not_called()

	def test_unattended_apply_uses_exact_sha_auth_without_tty(self):
		"""Signed exact-SHA authorization replaces redundant interactive DEPLOY typing."""
		argv = [
			'deploy', '--repo', str(self.repo), '--config', 'unused', '--apply',
			'--authorization', '/tmp/auth.json', '--signers', '/tmp/signers',
		]
		applied = mock.Mock(return_value={'commit': self.plan()['commit'], 'version': 'x', 'backup': 'b'})
		with mock.patch.object(DEPLOY, 'load_config', return_value=self.config), mock.patch.object(
			DEPLOY.sys, 'argv', argv
		), mock.patch.object(DEPLOY.sys.stdin, 'isatty', return_value=False), mock.patch.object(
			DEPLOY, 'apply_authorized_plan', applied
		), mock.patch('sys.stdout', new_callable=io.StringIO):
			DEPLOY.main()
		applied.assert_called_once()
		self.assertFalse(applied.call_args.kwargs.get('require_interactive_confirm'))

	def test_require_interactive_confirm_needs_tty(self):
		argv = [
			'deploy', '--repo', str(self.repo), '--config', 'unused', '--apply',
			'--authorization', '/tmp/auth.json', '--signers', '/tmp/signers',
			'--require-interactive-confirm',
		]
		from scripts import deployment_gates as gates
		from scripts import auto_deploy
		from scripts import release_authorization as auth
		from scripts import production_preflight as preflight
		signers = Path('/tmp/signers')
		plan = self.plan()
		with mock.patch.object(DEPLOY, 'load_config', return_value=self.config), mock.patch.object(
			DEPLOY.sys, 'argv', argv
		), mock.patch.object(DEPLOY.sys.stdin, 'isatty', return_value=False), mock.patch.object(
			DEPLOY, 'prepare'
		) as prepare, mock.patch('sys.stdout', new_callable=io.StringIO), mock.patch.object(
			gates, 'verify_signers_file', return_value=signers
		), mock.patch.object(auto_deploy, 'verify_signed_revision'), mock.patch.object(
			auth,
			'verify_candidate_authorized',
			return_value={
				'authorized': True,
				'scope': 'software_install_only',
				'physical_writes': False,
				'candidate': plan['commit'],
			},
		), mock.patch.object(
			DEPLOY,
			'run_unified_preflight',
			return_value={'decision': 'GO', 'errors': [], 'actionable': []},
		), mock.patch.object(
			preflight, 'admit_preflight_for_install', return_value='PREFLIGHT_PASSED'
		), mock.patch.dict(
			'sys.modules',
			{
				'deployment_gates': gates,
				'auto_deploy': auto_deploy,
				'release_authorization': auth,
				'production_preflight': preflight,
			},
		):
			with self.assertRaisesRegex(ValueError, 'Interactive confirm requested'):
				DEPLOY.main()
		prepare.assert_not_called()

	def test_apply_lock_released_after_failure(self):
		lock = DEPLOY.ApplyLock(self.config)
		with self.assertRaises(RuntimeError):
			with lock:
				raise RuntimeError('boom')
		self.assertFalse(Path(self.config['state_path'] + '.lock').exists())

	def test_apply_requires_authorization_and_signers(self):
		with mock.patch.object(DEPLOY, 'load_config', return_value=self.config), mock.patch.object(DEPLOY.sys, 'argv', ['deploy', '--repo', str(self.repo), '--config', 'unused', '--apply']), mock.patch.object(DEPLOY, 'prepare') as prepare, mock.patch('sys.stdout', new_callable=io.StringIO):
			with self.assertRaises(SystemExit):
				DEPLOY.main()
			prepare.assert_not_called()


	def test_health_rejects_nonobject_and_oversized_json(self):
		for raw in (b'[]', b'{"status":"ok","version":"2.35"}'+b' '*4096):
			with mock.patch.object(DEPLOY.urllib.request, 'build_opener') as factory:
				factory.return_value.open.return_value = io.BytesIO(raw)
				with self.assertRaises(RuntimeError):
					DEPLOY.check_health(self.config, '2.35', attempts=1)

	def test_ambiguous_upgrade_route_rejected(self):
		entry={'from':['2.30'],'version':'2.31','script':'upgrades/upgrade-infraops-v231.py'}
		with self.assertRaisesRegex(ValueError,'Ambiguous'):
			DEPLOY.upgrade_route({'schema':1,'latest':'2.31','upgrades':[entry,dict(entry)]},'2.30')


	def test_metadata_only_failure_does_not_start_services(self):
		plan = self.plan()
		plan['route'] = []
		original = DEPLOY.installed_sources(self.config)
		with mock.patch.object(DEPLOY, 'lifecycle') as lifecycle, mock.patch.object(DEPLOY, 'check_health', side_effect=RuntimeError('offline')), mock.patch.object(DEPLOY, 'check_production_readiness'):
			with self.assertRaisesRegex(RuntimeError, 'services untouched'):
				DEPLOY.install(self.config, plan, original)
			lifecycle.assert_not_called()
		self.assertEqual(DEPLOY.installed_sources(self.config), original)
		self.assertFalse(Path(self.config['state_path']).exists())

	def test_atomic_write_syncs_parent_after_replace(self):
		path = self.base / 'durable.json'
		with mock.patch.object(DEPLOY, 'sync_directory') as sync:
			sync.side_effect = lambda parent: self.assertEqual(path.read_bytes(), b'new')
			DEPLOY.atomic_write(path, b'new')
			sync.assert_called_once_with(path.parent)


	def test_insufficient_space_prevents_lifecycle(self):
		plan=self.plan()
		sources={'agent_path':agent('2.31'),'executor_path':b'updated=True\n'}
		with mock.patch.object(DEPLOY.shutil,'disk_usage',return_value=mock.Mock(free=0)),mock.patch.object(DEPLOY,'lifecycle') as lifecycle:
			with self.assertRaisesRegex(OSError,'Insufficient free space'):
				DEPLOY.install(self.config,plan,sources)
			lifecycle.assert_not_called()
		self.assertFalse(Path(self.config['backup_root']).exists())

	def test_corrupt_backup_prevents_lifecycle(self):
		plan=self.plan()
		sources={'agent_path':agent('2.31'),'executor_path':b'updated=True\n'}
		original_write=DEPLOY.atomic_write
		def corrupt(path,data,metadata=None):
			original_write(path,b'corrupt' if path.name=='agent_path.bak' else data,metadata)
		with mock.patch.object(DEPLOY,'atomic_write',side_effect=corrupt),mock.patch.object(DEPLOY,'lifecycle') as lifecycle:
			with self.assertRaisesRegex(ValueError,'backup integrity'):
				DEPLOY.install(self.config,plan,sources)
			lifecycle.assert_not_called()

	def test_metadata_only_source_mismatch_denied(self):
		plan=self.plan()
		plan['route']=[]
		with mock.patch.object(DEPLOY,'lifecycle') as lifecycle:
			with self.assertRaisesRegex(ValueError,'Metadata-only'):
				DEPLOY.install(self.config,plan,{'agent_path':agent('2.31'),'executor_path':b'updated=True\n'})
			lifecycle.assert_not_called()


	def test_interrupted_pre_mutate_auto_recovers(self):
		"""Interrupt before candidate write: live hashes still original → auto-clear pending."""
		plan=self.plan()
		sources={'agent_path':agent('2.31'),'executor_path':b'updated=True\n'}
		with mock.patch.object(DEPLOY,'lifecycle',side_effect=KeyboardInterrupt):
			with self.assertRaises(KeyboardInterrupt):
				DEPLOY.install(self.config,plan,sources)
		marker=DEPLOY.pending_path(self.config)
		self.assertTrue(marker.exists())
		data=json.loads(marker.read_text())
		self.assertEqual(data['commit'],plan['commit'])
		self.assertTrue(Path(data['backup']).is_dir())
		# Safe auto-recovery: originals intact, no candidate_start_attempted.
		report=DEPLOY.reconcile_interrupted_deploy(self.config)
		self.assertEqual(report['status'],'auto_recovered')
		self.assertFalse(marker.exists())
		retry=self.plan()
		self.assertEqual(retry['commit'],plan['commit'])

	def test_interrupted_after_candidate_start_blocks_auto_recover(self):
		plan=self.plan()
		marker=DEPLOY.pending_path(self.config)
		original={key:DEPLOY.digest(value) for key,value in DEPLOY.installed_sources(self.config).items()}
		marker.write_text(json.dumps({
			'schema':1,
			'commit':plan['commit'],
			'backup':str(self.base/'backup'),
			'original_hashes':original,
			'candidate_hashes':original,
			'candidate_start_attempted':True,
		}),encoding='utf-8')
		marker.chmod(0o600)
		with self.assertRaisesRegex(RuntimeError,'candidate startup attempted'):
			DEPLOY.reconcile_interrupted_deploy(self.config)
		with self.assertRaisesRegex(RuntimeError,'manual reconciliation'):
			self.plan()

	def test_pending_marker_cleared_only_after_success_or_complete_rollback(self):
		for health,remain in (([None],False),([RuntimeError('offline'),None],True),([RuntimeError('offline'),RuntimeError('still offline')],True)):
			with self.subTest(remain=remain,health=health):
				plan=self.plan()
				original=DEPLOY.installed_sources(self.config)
				with mock.patch.object(DEPLOY,'lifecycle'),mock.patch.object(DEPLOY,'check_health',side_effect=health),mock.patch.object(DEPLOY,'check_production_readiness'):
					if health[0] is None:
						DEPLOY.install(self.config,plan,original)
					else:
						with self.assertRaises(RuntimeError):
							DEPLOY.install(self.config,plan,original)
				self.assertEqual(DEPLOY.pending_path(self.config).exists(),remain)
				if remain:
					# Independent fixture iteration, not production reconciliation.
					DEPLOY.clear_pending(self.config)


	def test_git_replace_ref_cannot_change_materialized_commit(self):
		original=self.git('rev-parse','HEAD').decode().strip()
		(self.repo/'deploy'/'manifest.json').write_text('{}',encoding='utf-8')
		replacement=self.commit()
		self.git('replace',original,replacement)
		self.assertEqual(json.loads(DEPLOY.git(self.repo,'show',original+':deploy/manifest.json')),MANIFEST)

	def test_partial_initial_stop_keeps_pending_and_never_restarts(self):
		plan=self.plan()
		original=DEPLOY.installed_sources(self.config)
		with mock.patch.object(DEPLOY,'lifecycle',side_effect=RuntimeError('partial stop')) as lifecycle,mock.patch.object(DEPLOY,'check_health') as health,mock.patch.object(DEPLOY,'check_production_readiness') as ready:
			with self.assertRaisesRegex(RuntimeError,'initial stop incomplete'):
				DEPLOY.install(self.config,plan,{'agent_path':agent('2.35'),'executor_path':b'x=1\n'})
			lifecycle.assert_called_once_with(self.config,'stop_commands')
			health.assert_not_called()
			ready.assert_not_called()
		self.assertTrue(DEPLOY.pending_path(self.config).exists())
		self.assertEqual(DEPLOY.installed_sources(self.config),original)

	def test_failed_rollback_stop_never_overwrites_or_restarts(self):
		plan=self.plan()
		sources={'agent_path':agent('2.31'),'executor_path':b'updated=True\n'}
		with mock.patch.object(DEPLOY,'lifecycle',side_effect=[None,None,RuntimeError('stop failed')]) as lifecycle,mock.patch.object(DEPLOY,'check_health',side_effect=RuntimeError('offline')),mock.patch.object(DEPLOY,'check_production_readiness'):
			with self.assertRaisesRegex(RuntimeError,'rollback incomplete'):
				DEPLOY.install(self.config,plan,sources)
		self.assertEqual(DEPLOY.installed_sources(self.config),sources)
		self.assertEqual([c.args[1] for c in lifecycle.call_args_list],['stop_commands','start_commands','stop_commands'])
		self.assertTrue(DEPLOY.pending_path(self.config).exists())

	def test_pre_start_source_failure_can_restore_old_sources(self):
		plan=self.plan()
		original=DEPLOY.installed_sources(self.config)
		sources={'agent_path':agent('2.35'),'executor_path':b'updated=True\n'}
		write=DEPLOY.atomic_write
		def fail_candidate(path,data,metadata=None):
			if path==Path(self.config['executor_path']) and data==sources['executor_path']:
				raise OSError('simulated installation failure')
			return write(path,data,metadata)
		with mock.patch.object(DEPLOY,'atomic_write',side_effect=fail_candidate),mock.patch.object(DEPLOY,'lifecycle') as lifecycle,mock.patch.object(DEPLOY,'check_health'),mock.patch.object(DEPLOY,'check_production_readiness'):
			with self.assertRaisesRegex(RuntimeError,'original sources restored'):
				DEPLOY.install(self.config,plan,sources)
		self.assertEqual(DEPLOY.installed_sources(self.config),original)
		self.assertFalse(DEPLOY.pending_path(self.config).exists())
		self.assertEqual([x.args[1] for x in lifecycle.call_args_list],['stop_commands','stop_commands','start_commands'])

	def test_database_backup_failure_prevents_source_replacement(self):
		plan=self.plan()
		original=DEPLOY.installed_sources(self.config)
		with mock.patch.object(DEPLOY,'deployment_database_backup',side_effect=OSError('backup failed')),mock.patch.object(DEPLOY,'lifecycle') as lifecycle,mock.patch.object(DEPLOY,'check_health'),mock.patch.object(DEPLOY,'check_production_readiness'):
			with self.assertRaisesRegex(RuntimeError,'backup failed'):
				DEPLOY.install(self.config,plan,{'agent_path':agent('2.35'),'executor_path':b'x=1\n'})
		self.assertEqual(DEPLOY.installed_sources(self.config),original)
		self.assertEqual([x.args[1] for x in lifecycle.call_args_list],['stop_commands','start_commands'])

	def test_duplicate_database_paths_denied_before_service_stop(self):
		self.config['database_paths']*=2
		with mock.patch.object(DEPLOY,'lifecycle') as lifecycle:
			with self.assertRaisesRegex(ValueError,'duplicate database'):
				DEPLOY.install(self.config,self.plan(),{'agent_path':agent('2.35'),'executor_path':b'x=1\n'})
			lifecycle.assert_not_called()

	def test_candidate_environment_excludes_inherited_secrets(self):
		with mock.patch.dict(DEPLOY.os.environ,{'OPENAI_API_KEY':'secret','SSH_AUTH_SOCK':'/secret','PYTHONPATH':'/untrusted','INFRAOPS_JIRA_TOKEN':'secret'}):
			env=DEPLOY.candidate_environment(self.base)
		self.assertNotIn('secret',str(env))
		self.assertNotIn('PYTHONPATH',env)
		self.assertEqual(env['INFRAOPS_ENV'],'test')
		self.assertEqual(Path(env['HOME']).stat().st_mode&0o777,0o700)

	def test_subprocess_failure_does_not_expose_argv_or_stderr(self):
		plan=self.plan()
		error=subprocess.CalledProcessError(1,['command','private-token'],stderr=b'private-token')
		with mock.patch.object(DEPLOY,'lifecycle',side_effect=error):
			with self.assertRaises(RuntimeError) as caught:
				DEPLOY.install(self.config,plan,{'agent_path':agent('2.35'),'executor_path':b'x=1\n'})
		self.assertNotIn('private-token',str(caught.exception))
		self.assertTrue(DEPLOY.pending_path(self.config).exists())

	def test_preflight_invalid_database_stops_before_lifecycle(self):
		Path(self.config['database_paths'][0]).write_bytes(b'not sqlite')
		with mock.patch.object(DEPLOY,'lifecycle') as lifecycle:
			with self.assertRaises((ValueError,sqlite3.DatabaseError)):
				DEPLOY.install(self.config,self.plan(),{'agent_path':agent('2.35'),'executor_path':b'x=1\n'})
			lifecycle.assert_not_called()

	def test_missing_lifecycle_executable_stops_before_backup(self):
		self.config['stop_commands']=[['/nonexistent/infraops-stop']]
		with mock.patch.object(DEPLOY,'lifecycle') as lifecycle:
			with self.assertRaisesRegex(ValueError,'executable unavailable'):
				DEPLOY.install(self.config,self.plan(),{'agent_path':agent('2.35'),'executor_path':b'x=1\n'})
			lifecycle.assert_not_called()
		self.assertFalse(Path(self.config['backup_root']).exists())

	def test_database_estimates_are_included_in_disk_budget(self):
		original=DEPLOY.installed_sources(self.config)
		with mock.patch.object(DEPLOY.shutil,'disk_usage',return_value=mock.Mock(free=2*1024*1024)):
			DEPLOY.check_install_space(self.config,original,original,None)
			with self.assertRaisesRegex(OSError,'Insufficient free space'):
				DEPLOY.check_install_space(self.config,original,original,None,[{'estimated_bytes':2*1024*1024}])

	def test_lifecycle_timeout_is_bounded(self):
		with mock.patch.object(DEPLOY,'run') as run:
			DEPLOY.lifecycle(self.config,'stop_commands')
			self.assertEqual(run.call_args.kwargs['timeout'],60)

	def test_executor_ledger_backup_exact_bytes(self):
		with mock.patch.object(DEPLOY,'lifecycle'),mock.patch.object(DEPLOY,'check_health'),mock.patch.object(DEPLOY,'check_production_readiness'):
			backup=DEPLOY.install(self.config,self.plan(),{'agent_path':agent('2.35'),'executor_path':b'x=1\n'})
		row=json.loads((backup/'deployment.json').read_text())['executor_ledger_backups'][0]
		self.assertEqual((backup/row['file']).read_bytes(),Path(row['source']).read_bytes())
		self.assertEqual(row['sha256'],DEPLOY.digest((backup/row['file']).read_bytes()))
		self.assertFalse(row['automatic_restore'])

	def test_missing_ledger_prevents_service_stop(self):
		Path(self.config['executor_ledger_paths'][0]).unlink()
		with mock.patch.object(DEPLOY,'lifecycle') as lifecycle:
			with self.assertRaises(OSError):
				DEPLOY.install(self.config,self.plan(),{'agent_path':agent('2.35'),'executor_path':b'x=1\n'})
			lifecycle.assert_not_called()

	def test_sandbox_command_isolated_and_fail_closed(self):
		# Unit job may not install bubblewrap; prove isolation argv with a fake bwrap path.
		bwrap = self.base / 'bwrap'
		bwrap.write_text('#!/bin/sh\n')
		bwrap.chmod(0o755)
		real_is_file = DEPLOY.Path.is_file
		def fake_is_file(path):
			if str(path) == '/usr/bin/bwrap':
				return True
			return real_is_file(path)
		with mock.patch.object(DEPLOY.sys,'executable','/usr/bin/python3'), \
		     mock.patch.object(DEPLOY.Path,'is_file',fake_is_file), \
		     mock.patch.object(DEPLOY,'run',side_effect=FileNotFoundError) as run:
			with self.assertRaises(FileNotFoundError):
				DEPLOY.sandbox_candidate_run(self.base,self.base,['/usr/bin/python3','-m','unittest'])
		argv=run.call_args.args[0]
		self.assertEqual(argv[0],'/usr/bin/bwrap')
		for flag in ('--unshare-all','--clearenv','--cap-drop','--die-with-parent'):
			self.assertIn(flag,argv)
		self.assertNotIn('/var/run/docker.sock',argv)
		self.assertNotIn('/root',argv)
		self.assertEqual(run.call_args.kwargs['timeout'],300)
		# Explicit deployment-sandbox context marker for nested-test exclusion.
		marker_pairs=list(zip(argv,argv[1:]))
		self.assertIn(('--setenv',DEPLOY.DEPLOYMENT_SANDBOX_MARKER),marker_pairs)
		idx=argv.index(DEPLOY.DEPLOYMENT_SANDBOX_MARKER)
		self.assertEqual(argv[idx-1],'--setenv')
		self.assertEqual(argv[idx+1],DEPLOY.DEPLOYMENT_SANDBOX_VALUE)
		self.assertTrue(DEPLOY.in_deployment_sandbox({DEPLOY.DEPLOYMENT_SANDBOX_MARKER:DEPLOY.DEPLOYMENT_SANDBOX_VALUE}))
		self.assertFalse(DEPLOY.in_deployment_sandbox({}))

	def test_candidate_output_rejects_symlink_and_hardlink(self):
		target=self.base/'target.py'
		target.write_text('x=1')
		link=self.base/'link.py'
		link.symlink_to(target)
		with self.assertRaises(ValueError):
			DEPLOY.read_candidate_output(self.base,link)
		DEPLOY.os.link(target,self.base/'hard.py')
		with self.assertRaises(ValueError):
			DEPLOY.read_candidate_output(self.base,target)

	def test_unverified_stop_keeps_pending_and_does_not_replace(self):
		original=DEPLOY.installed_sources(self.config)
		self.quiescence.side_effect=[None,RuntimeError('still running')]
		with mock.patch.object(DEPLOY,'lifecycle') as lifecycle:
			with self.assertRaisesRegex(RuntimeError,'quiescence unknown'):
				DEPLOY.install(self.config,self.plan(),{'agent_path':agent('2.35'),'executor_path':b'x=1\n'})
		lifecycle.assert_called_once_with(self.config,'stop_commands')
		self.assertTrue(DEPLOY.pending_path(self.config).exists())
		self.assertEqual(DEPLOY.installed_sources(self.config),original)

	def test_restart_after_backup_keeps_pending(self):
		original=DEPLOY.installed_sources(self.config)
		self.quiescence.side_effect=[None,None,RuntimeError('restarted')]
		with mock.patch.object(DEPLOY,'lifecycle') as lifecycle:
			with self.assertRaisesRegex(RuntimeError,'quiescence unknown'):
				DEPLOY.install(self.config,self.plan(),{'agent_path':agent('2.35'),'executor_path':b'x=1\n'})
		lifecycle.assert_called_once()
		self.assertEqual(DEPLOY.installed_sources(self.config),original)
		self.assertTrue(DEPLOY.pending_path(self.config).exists())

	def test_collect_process_specs_requires_agent_and_executor(self):
		cfg = dict(self.config)
		cfg['process_identity'] = {
			'agent': {'kind': 'systemd', 'unit': 'infraops-agent.service'},
			'executor': {'kind': 'systemd', 'unit': 'infraops-executor.service'},
		}
		agent_path = cfg['agent_path']
		executor_path = cfg['executor_path']

		def fake_pid(unit):
			return {'infraops-agent.service': 1001, 'infraops-executor.service': 1002}[unit]

		def reader(pid):
			if pid == 1001:
				exact = f'/usr/bin/python3\x00{agent_path}'.encode()
				return {'pid': pid, 'exe': '/usr/bin/python3', 'cmdline_exact': exact}
			exact = f'/usr/bin/python3\x00{executor_path}'.encode()
			return {'pid': pid, 'exe': '/usr/bin/python3', 'cmdline_exact': exact}

		with mock.patch.object(DEPLOY, '_systemd_main_pid', side_effect=fake_pid):
			rows = DEPLOY.collect_process_specs(cfg, identity_reader=reader)
		self.assertEqual({row['role'] for row in rows}, {'agent', 'executor'})
		with self.assertRaisesRegex(ValueError, 'process_identity_agent_executor_required'):
			DEPLOY.collect_process_specs({'process_identity': {'agent': cfg['process_identity']['agent']}}, identity_reader=reader)


if __name__ == '__main__':
	unittest.main()
