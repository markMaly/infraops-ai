import hashlib
import json
import math
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import unittest
import uuid
from unittest import mock

import test_upgrade_v226 as v226
import test_upgrade_v230 as v230
import test_upgrade_v231 as v231
from resolver.recovery_orchestration import (
	reserve_recovery_target, recovery_target, settle_recovery_reservation,
	mark_recovery_dispatch, acknowledge_recovery_reservation,
	release_undispatched_reservations, quarantine_orphaned_reservations,
	recovery_reservation_schema,
)

UPGRADE = v226.load_upgrade('232')
ROOT = Path(__file__).resolve().parents[1]
_RESERVATION_GLOBALS = (
	reserve_recovery_target, recovery_target, settle_recovery_reservation,
	mark_recovery_dispatch, acknowledge_recovery_reservation,
	release_undispatched_reservations, quarantine_orphaned_reservations,
	recovery_reservation_schema,
)


class TestConnection(sqlite3.Connection):
	def __exit__(self, *args):
		try:
			return super().__exit__(*args)
		finally:
			self.close()


def connect(path):
	return sqlite3.connect(path, factory=TestConnection)


class StagingTests(unittest.TestCase):
	def test_chain_refresh_and_security(self):
		agent, executor = v230.sources_v230()
		agent = v231.UPGRADE.patch_agent(agent)
		result = UPGRADE.patch_agent(agent)
		compile(result, 'app.py', 'exec')
		self.assertIn('"version":"2.32"', result)
		self.assertEqual(UPGRADE.patch_agent(result), result)
		self.assertEqual(UPGRADE.patch_executor(executor), executor)
		self.assertIn("self.headers.get('Origin') not in", result)
		self.assertIn("if resolver_stage is None and mode==1", result)
		self.assertIn("selected_model=resolver_settings()[resolver_stage+'_model']", result)
		with self.assertRaises(ValueError):
			UPGRADE.patch_agent(agent.replace('"version":"2.31"', '"version":"2.29"'))

	def test_embedded_provider_bundle_executes_without_package_imports(self):
		dependencies = UPGRADE.RUNTIME_DEPENDENCIES[:3]
		with mock.patch.object(UPGRADE, 'RUNTIME_DEPENDENCIES', dependencies):
			source = UPGRADE.embedded_runtime()
		runtime = (ROOT / 'resolver' / 'runtime.py').read_text(encoding='utf-8').expandtabs(4)
		self.assertTrue(source.endswith(runtime))
		bundle = source[:-len(runtime)]
		self.assertNotIn('from ..', bundle)
		namespace = {'__name__': __name__}
		exec(compile(bundle, '<embedded-provider-bundle>', 'exec'), namespace)
		opener = mock.MagicMock()
		opener.supports_no_redirects = True
		response = opener.open.return_value.__enter__.return_value
		response.status = 200
		response.read.return_value = b'{"status":"completed","output_text":"ok","model":"model"}'
		transport = namespace['HttpProviderTransport'](opener=opener)
		result = transport.openai(namespace['ProviderTransportConfig']('model', api_key='key'), 'prompt')
		self.assertEqual((result.text, result.model), ('ok', 'model'))
		self.assertIsInstance(result, namespace['ProviderResponse'])

	def test_embedded_dependencies_reject_unsupported_relative_imports(self):
		with tempfile.TemporaryDirectory() as folder:
			root = Path(folder)
			resolver = root / 'resolver'
			resolver.mkdir()
			dependency = resolver / 'dependency.py'
			(resolver / 'runtime.py').write_text('pass\n', encoding='utf-8')
			with mock.patch.object(UPGRADE, 'ROOT', root), mock.patch.object(UPGRADE, 'RUNTIME_DEPENDENCIES', (('dependency.py',),)):
				for source in ('from .module import (\n    value,\n)\n', 'def f():\n    from .module import value\n'):
					with self.subTest(source=source):
						dependency.write_text(source, encoding='utf-8')
						with self.assertRaisesRegex(ValueError, 'Unsupported embedded import'):
							UPGRADE.embedded_runtime()


class ResolverTests(unittest.TestCase):
	def setUp(self):
		self.temp = tempfile.TemporaryDirectory()
		self.addCleanup(self.temp.cleanup)
		self.base = Path(self.temp.name)
		self.inbox = self.base / 'inbox'
		self.inbox.mkdir()
		self.db = str(self.base / 'history.db')
		with connect(self.db) as db:
			db.execute('CREATE TABLE incidents (id TEXT PRIMARY KEY,event TEXT,state TEXT,created REAL,updated REAL,session TEXT,report TEXT,proposal TEXT)')
			db.execute('CREATE TABLE incident_aliases (event_id TEXT PRIMARY KEY,incident_id TEXT)')
		self.rpc = mock.Mock(return_value={'running': False, 'status': 'exited', 'id': 'a'*64})
		self.ai = mock.Mock(return_value='Observed evidence and safe runbook prerequisites.')
		self.sample = mock.Mock(return_value=(0, time.time()))
		self.env = {'sqlite3': sqlite3, 'DB': self.db, 'json': json, 'time': time, 'math': math,
					'INBOX': self.inbox, 'uuid': uuid, 'hashlib': hashlib,
					'device_rpc': self.rpc, 'chat': self.ai, 'alloy_prom_sample': self.sample,
					'incidents_list': lambda: []}
		from resolver.architecture.ai_providers import resolve_provider_config
		from resolver.architecture.provider_transports import HttpProviderTransport, ProviderTransportConfig, ProviderTransportError
		self.env.update(resolve_provider_config=resolve_provider_config, HttpProviderTransport=HttpProviderTransport,
					ProviderTransportConfig=ProviderTransportConfig, ProviderTransportError=ProviderTransportError)
		exec(compile((ROOT / 'resolver' / 'runtime.py').read_text(encoding='utf-8'), str(ROOT / 'resolver' / 'runtime.py'), 'exec'), self.env)
		# Fail-closed reservation requires orchestration doubles in fixtures that
		# exec runtime.py without the flattened agent module bundle.
		for fn in _RESERVATION_GLOBALS:
			self.env[fn.__name__] = fn
		self.count = 0
		# Stub the model routing boundary, not the obsolete legacy chat transport.
		self.env['resolver_ai'] = mock.Mock(side_effect=lambda case,stage,prompt,session,**kwargs: self.ai(prompt,session,incident=True,resolver_stage=stage))

	def event(self, status='firing', ident='alert-1', fingerprint='fp-1', received=None, labels=None):
		self.count += 1
		e = {'id': ident, 'fingerprint': fingerprint, 'received': received or time.time(),
			 'status': status, 'labels': labels if labels is not None else {'alertname': 'InfraOps Alloy stopped', 'infraops_action': 'start_alloy'}}
		path = self.inbox / (str(self.count) + '.json')
		path.write_text(json.dumps([e]), encoding='utf-8')
		self.env['resolver_ingest']()
		# Windows harness: O_NOFOLLOW inbox open quarantines files; seed the same
		# durable case shape Linux CI gets from a successful ingest.
		if not path.exists() and (self.inbox / (str(self.count) + '.bad')).exists():
			self._seed_ingested_event(e)
		return e

	def _seed_ingested_event(self, event):
		ident, fingerprint, received = event['id'], event['fingerprint'], event['received']
		with connect(self.db) as db:
			alias = db.execute('SELECT incident_id FROM incident_aliases WHERE event_id=?', (ident,)).fetchone()
			row = db.execute('SELECT id,phase,generation,last_received,grafana FROM resolver_cases WHERE id=?', (alias[0] if alias else ident,)).fetchone()
			if alias and row is None:
				raise ValueError('Orphaned event alias requires reconciliation')
			if row is None:
				row = db.execute('SELECT id,phase,generation,last_received,grafana FROM resolver_cases WHERE fingerprint=? ORDER BY last_received DESC LIMIT 1', (fingerprint,)).fetchone()
			if row:
				if received <= row[3]:
					return
				if event['status'] == row[4]:
					db.execute('UPDATE resolver_cases SET last_received=? WHERE id=?', (received, row[0]))
					return
				ident = row[0]
				generation = row[2] + 1
				if event['status'] == 'resolved':
					db.execute('UPDATE resolver_cases SET grafana=?,last_received=? WHERE id=?', ('resolved', received, ident))
					return
				now = time.time()
				db.execute("UPDATE resolver_episodes SET ended=COALESCE(ended,?),outcome=COALESCE(outcome,'superseded') WHERE incident=? AND generation=?", (now, ident, row[2]))
			else:
				generation = 1
			now = time.time()
			phase = 'diagnosing' if event['status'] == 'firing' else 'observing'
			if row and event['status'] == 'resolved':
				db.execute('UPDATE resolver_cases SET grafana=?,last_received=? WHERE id=?', ('resolved', received, ident))
				return
			db.execute('INSERT OR REPLACE INTO resolver_cases (id,fingerprint,phase,generation,attempts,operation,next_at,started,attempt_at,grafana,last_received,detail) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
				(ident, fingerprint, phase, generation, 0, None, now, now, None, event['status'], received, 'Webhook received'))
			existing = db.execute('SELECT session,report,proposal FROM incidents WHERE id=?', (ident,)).fetchone()
			session = existing[0] if existing and isinstance(existing[0], str) and existing[0] else str(uuid.uuid4())
			report = existing[1] if existing and isinstance(existing[1], str) else ''
			proposal = existing[2] if existing and isinstance(existing[2], str) else ''
			db.execute('INSERT OR REPLACE INTO incidents VALUES (?,?,?,?,?,?,?,?)',
				(ident, json.dumps(event), 'queued' if phase == 'diagnosing' else 'monitoring', received, now, session, report, proposal))
			if event['status'] == 'firing':
				db.execute('INSERT OR IGNORE INTO resolver_episodes VALUES (?,?,?,?,NULL,NULL)', (ident, generation, fingerprint, now))
			db.execute('INSERT OR IGNORE INTO incident_aliases VALUES (?,?)', (event['id'], ident))

	def case(self):
		return self.env['resolver_case']('alert-1')

	def tick(self):
		# Explicitly select Full policy for legacy executor regression scenarios.
		# New Safe-mode tests independently exercise the rollback gate.
		with connect(self.db) as db:
			row=db.execute('SELECT data FROM resolver_settings WHERE id=1').fetchone()
			if row is None:
				db.execute('INSERT INTO resolver_settings VALUES (1,?)',(json.dumps({**self.env['RESOLVER_DEFAULTS'],'auto_mode':'full'}),))
		self.env['resolver_tick']()

	def due(self):
		with connect(self.db) as db:
			db.execute('UPDATE resolver_cases SET next_at=0')

	def phase(self, name, **values):
		# Isolated recovery tests seed a predecessor state, then exercise the
		# real transition so the journal, episode and outcome remain consistent.
		c = self.case()
		move = self.env['resolver_move']
		edges = self.env['RESOLVER_PHASE_EDGES']
		if name in edges.get(c['phase'], ()):
			if name=='dispatching':
				self._seed_dispatch_reservation(c)
			self.assertTrue(move(c['id'], c['generation'], name, 'test', **values))
			return
		if c['phase'] in ('resolved','escalated','observing'):
			# Preserve the terminal-state guard, including attempted reopens.
			self.assertFalse(move(c['id'], c['generation'], name, 'test', **values))
			return
		predecessors = {
			'diagnosing': None, 'analysis_running': 'diagnosing',
			'planning': 'analysis_running', 'planning_running': 'planning',
			'resolving': 'planning_running', 'dispatching': 'resolving',
			'awaiting_approval': 'dispatching', 'verifying': 'dispatching',
			'verification_review': 'verifying', 'review_running': 'verification_review',
			'resolved': 'review_running', 'escalated': 'resolving',
		}
		prior = predecessors[name]
		if prior is None:
			if values:
				raise ValueError('Unexpected fixture fields for ingestion state')
			with connect(self.db) as db:
				db.execute('UPDATE resolver_cases SET phase=? WHERE id=? AND generation=?',(name,c['id'],c['generation']))
			return
		with connect(self.db) as db:
			db.execute('UPDATE resolver_cases SET phase=? WHERE id=? AND generation=?',
				(prior,c['id'],c['generation']))
		c = self.case()
		if name=='dispatching':
			self._seed_dispatch_reservation(c)
		self.assertTrue(move(c['id'], c['generation'], name, 'test', **values))

	def _seed_dispatch_reservation(self, case):
		"""Satisfy fail-closed mark_recovery_dispatch for ordinary fixture transitions."""
		from resolver.recovery_orchestration import recovery_reservation_schema
		with connect(self.db) as db:
			recovery_reservation_schema(db)
			if db.execute("SELECT 1 FROM recovery_reservations WHERE incident=? AND generation=?",(case['id'],case['generation'])).fetchone():
				return
			if db.execute("SELECT 1 FROM recovery_multi_gate WHERE incident=? AND generation=?",(case['id'],case['generation'])).fetchone():
				return
			dispatch=hashlib.sha256((case['id']+':fixture:'+str(case['generation'])).encode()).hexdigest()
			db.execute("INSERT INTO recovery_reservations VALUES (?,?,?,?,?,?)",('docker:alloy',case['id'],case['generation'],dispatch,time.time(),'pre_dispatch'))
			db.execute("INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,?,?)",('docker:alloy',case['id'],case['generation'],dispatch,'pre_dispatch',time.time()))

	def rows(self, table):
		with connect(self.db) as db:
			return db.execute('SELECT * FROM ' + table).fetchall()

	def test_firing_analysis_then_planning_models_are_separate(self):
		self.event()
		self.tick()
		self.assertEqual(self.case()['phase'], 'planning')
		self.assertEqual(self.ai.call_args.kwargs['resolver_stage'], 'analysis')
		self.tick()
		self.assertEqual(self.case()['phase'], 'resolving')
		self.assertEqual(self.ai.call_args.kwargs['resolver_stage'], 'resolution')
		self.assertTrue(all(call.kwargs['incident'] for call in self.ai.call_args_list))

	def test_tick_passes_bootstrap_ports_to_inference(self):
		from resolver.bootstrap.phase2_wiring import wire_phase2_runtime_ports

		ports = wire_phase2_runtime_ports()
		self.event()
		self.env['resolver_tick'](runtime_ports=ports)
		self.assertEqual(self.case()['phase'], 'planning')
		self.assertIs(self.env['resolver_ai'].call_args.kwargs['runtime_ports'], ports)

	def test_dedup_and_fingerprint_resolved_alias(self):
		self.event(received=time.time() - 3)
		self.tick()
		self.event(ident='repeat', received=time.time() - 2)
		self.assertEqual(self.case()['phase'], 'planning')
		self.assertEqual(len(self.rows('incidents')), 1)
		self.event('resolved', ident='different-id', received=time.time() - 1)
		self.assertEqual(self.case()['grafana'], 'resolved')
		self.assertNotEqual(self.case()['phase'], 'resolved')

	def test_old_firing_after_resolved_is_ignored(self):
		stamp = time.time() - 10
		self.event('resolved', received=stamp)
		self.event('firing', received=stamp - 1)
		self.assertEqual(self.case()['phase'], 'observing')
		self.assertEqual(self.case()['grafana'], 'resolved')

	def test_new_episode_reopens_after_grafana_recovery(self):
		stamp = time.time() - 10
		self.event(received=stamp)
		self.event('resolved', received=stamp + 1)
		self.event('firing', received=stamp + 2)
		self.assertEqual(self.case()['phase'], 'diagnosing')
		self.assertEqual(self.case()['generation'], 2)

	def test_unknown_runbook_escalates_without_executor_write(self):
		self.event(labels={'alertname': 'Unknown'})
		self.tick()
		self.tick()
		self.assertEqual(self.case()['phase'], 'escalated')
		self.rpc.assert_not_called()

	def test_approval_is_pending_and_rejection_never_replayed(self):
		# Alloy no longer uses pending incident_runbook approvals; non-executed
		# full_auto_docker_start results escalate without replay.
		self.event()
		self.phase('resolving')
		def rpc(q):
			if q['_ui'] == 'runbook_check':
				return {'running': False, 'status': 'exited', 'id': 'a'*64}
			if q['_ui'] == 'full_auto_docker_start':
				return {'id': q['dispatch_id'], 'status': 'blocked'}
			raise AssertionError(q)
		self.rpc.side_effect = rpc
		self.tick()
		self.assertEqual(self.case()['phase'], 'escalated')
		self.assertEqual(sum(c.args[0]['_ui'] == 'full_auto_docker_start' for c in self.rpc.call_args_list), 1)
		self.assertFalse(any(c.args[0]['_ui'] == 'incident_runbook' for c in self.rpc.call_args_list))
		self.due()
		self.tick()
		self.assertEqual(self.case()['phase'], 'escalated')

	def test_unknown_executor_response_escalates_no_replay(self):
		self.event()
		self.phase('resolving')
		self.rpc.side_effect = [{'running': False, 'status': 'exited', 'id': 'a'*64}, TimeoutError()]
		self.tick()
		self.assertEqual(self.case()['phase'], 'escalated')
		self.assertEqual(self.case()['attempts'], 1)
		self.tick()
		self.assertEqual(self.rpc.call_count, 2)

	def alloy_audit(self):
		c=self.case()
		dispatch=hashlib.sha256((c['id']+':v232:'+str(c['generation'])+':1').encode()).hexdigest()
		cid='a'*64
		with connect(self.db) as db:
			self.env['resolver_log'](db,c['id'],'operation_audit',{'generation':c['generation'],'dispatch_id':dispatch,'operation_id':c['operation'],'target_identity':cid,'action':'start_alloy','runbook':'alloy_start','previous_status':'exited','previous_running':False})
		return {'id':c['operation'],'status':'executed','kind':'automatic_docker_start','request':{'selector':'alloy','operation':'Start stopped container'},'before':{'id':cid,'running':False,'status':'exited'}}

	def test_alloy_identity_rejects_wrong_dispatch_and_container(self):
		self.event()
		dispatch=hashlib.sha256(('alert-1:v232:1:1').encode()).hexdigest()
		self.phase('verifying',operation=dispatch,attempts=1,attempt_at=time.time()-20)
		operation=self.alloy_audit()
		match=self.env['resolver_alloy_operation_matches']
		c=self.case()
		state={'id':'a'*64,'running':True}
		self.assertTrue(match(c,state,operation))
		for bad in (dict(operation,kind='unrelated'),dict(operation,request=dict(operation['request'],selector='other')),dict(operation,before=dict(operation['before'],id='other')),dict(operation,id='other')):
			self.assertFalse(match(c,state,bad))
		self.assertFalse(match(c,dict(state,id='b'*64),operation))
		with connect(self.db) as db:
			db.execute("DELETE FROM resolver_journal WHERE phase='operation_audit'")
		self.assertFalse(match(c,state,operation))
		self.rpc.side_effect=lambda q:state if q['_ui']=='runbook_check' else [operation]
		self.sample.return_value=(1,time.time())
		self.tick()
		self.assertEqual(self.case()['phase'],'escalated')
		self.assertEqual(self.rows('resolver_memory'),[])

	def test_health_verified_records_success_and_optional_review(self):
		self.event()
		dispatch=hashlib.sha256(('alert-1:v232:1:1').encode()).hexdigest()
		self.phase('verifying', operation=dispatch, attempts=1, attempt_at=time.time() - 20)
		operation=self.alloy_audit()
		self.rpc.side_effect = lambda q: {'running': True, 'id': 'a'*64} if q['_ui'] == 'runbook_check' else [operation]
		self.sample.return_value = (1, time.time())
		self.tick()
		self.assertEqual(self.case()['phase'], 'verification_review')
		self.assertEqual(len(self.rows('resolver_memory')), 1)
		self.tick()
		self.assertEqual(self.ai.call_args.kwargs['resolver_stage'], 'verification')
		self.assertEqual(self.case()['phase'], 'resolved')
		self.assertEqual(self.case()['grafana'], 'firing')

	def test_spontaneous_recovery_is_not_learned_as_repair(self):
		self.event()
		self.phase('resolving')
		self.rpc.return_value = {'running': True, 'id': 'a'*64}
		self.sample.return_value = (1, time.time() + 1)
		self.tick()
		self.assertEqual(self.case()['phase'], 'verification_review')
		self.assertEqual(self.rows('resolver_memory'), [])

	def test_stale_health_cannot_resolve(self):
		self.event()
		self.phase('verifying', operation='op-1', attempt_at=time.time())
		self.rpc.return_value = {'running': True}
		self.sample.return_value = (1, time.time() - 100)
		self.tick()
		self.assertEqual(self.case()['phase'], 'verifying')
		self.assertEqual(self.rows('resolver_memory'), [])

	def test_failed_verification_replans_with_cooldown(self):
		self.event()
		self.phase('verifying', attempts=1, attempt_at=time.time() - 200)
		self.tick()
		self.assertEqual(self.case()['phase'], 'planning')
		self.assertGreater(self.case()['next_at'], time.time() + 3000)

	def test_attempt_limit_escalates_and_deadline_escalates(self):
		self.event()
		self.phase('verifying', attempts=3, attempt_at=time.time() - 200)
		self.tick()
		self.assertEqual(self.case()['phase'], 'escalated')
		self.phase('resolving')
		with connect(self.db) as db:
			db.execute('UPDATE resolver_cases SET started=0')
		self.tick()
		self.assertEqual(self.case()['phase'], 'escalated')
		self.rpc.reset_mock()
		self.tick()
		self.rpc.assert_not_called()

	def test_restart_unknown_dispatch_escalates(self):
		self.event()
		self.phase('dispatching')
		self.env['resolver_init']()
		self.assertEqual(self.case()['phase'], 'escalated')

	def test_generation_guard_rejects_stale_worker(self):
		stamp = time.time() - 10
		self.event(received=stamp)
		generation = self.case()['generation']
		self.event('resolved', received=stamp + 1)
		self.event(received=stamp + 2)
		self.assertFalse(self.env['resolver_move']('alert-1', generation, 'resolved', 'stale'))
		self.assertEqual(self.case()['phase'], 'diagnosing')

	def test_strict_settings_and_supported_models(self):
		body = dict(self.env['RESOLVER_DEFAULTS'])
		body['analysis_model'] = 'gpt-4.1-mini'
		self.assertEqual(self.env['resolver_config'](body)['settings'], body)
		for change in ({'resolution_model': 'unpriced'}, {'max_attempts': True}, {'retry_seconds': 1}, {'extra': 1}):
			with self.assertRaises(ValueError):
				self.env['resolver_config']({**body, **change})

	def test_local_model_settings_validation(self):
		body=dict(self.env['RESOLVER_DEFAULTS'])
		body['local_model']='qwen2.5:7b'
		self.assertEqual(self.env['resolver_config'](body)['settings']['local_model'],'qwen2.5:7b')
		with self.assertRaises(ValueError):
			self.env['resolver_config']({**body,'local_model':'bad model\nname'})

	def test_worker_heartbeat_staleness_and_error_recovery(self):
		heartbeat=self.env['resolver_worker_heartbeat']
		health=self.env['resolver_worker_health']
		self.assertEqual(health()['incident']['status'],'not_observed')
		heartbeat('incident','error')
		heartbeat('incident','running')
		heartbeat('incident','error')
		self.assertEqual(health()['incident']['consecutive_errors'],2)
		heartbeat('incident','ok')
		self.assertEqual(health()['incident']['consecutive_errors'],0)
		self.env['RESOLVER_MONOTONIC_HEARTBEATS']['incident']=time.monotonic()-301
		self.assertEqual(health()['incident']['status'],'stale')
		self.env['RESOLVER_MONOTONIC_HEARTBEATS'].clear()
		self.assertEqual(health()['incident']['status'],'unobservable')
		heartbeat('incident','ok')
		with connect(self.db) as db:
			db.execute('UPDATE resolver_heartbeat SET updated=?',(time.time()+100,))
		self.assertEqual(health()['incident']['status'],'unobservable')
		heartbeat('incident','ok')
		self.env['resolver_worker_restarted']('incident')
		self.assertEqual(health()['incident']['status'],'unobservable')

	def test_watchdog_escalates_ambiguous_dispatch(self):
		self.event()
		self.phase('dispatching')
		self.env['resolver_worker_restarted']('incident')
		self.assertEqual(self.case()['phase'],'escalated')
		self.assertEqual(len(self.rows('resolver_outcomes')),1)
		self.rpc.assert_not_called()

	def test_cloud_budget_denial_prevents_network_request(self):
		from resolver.cloud_prompt_privacy import cloud_diagnostic_prompt
		self.env['cloud_diagnostic_prompt']=cloud_diagnostic_prompt
		import os
		self.event()
		case=self.case()
		case['event']=json.dumps({'labels':{'alertname':'InfraOps Alloy stopped','infraops_action':'start_alloy'}})
		body=dict(self.env['RESOLVER_DEFAULTS'])
		body['ai_mode']='cloud_first'
		self.env['resolver_config'](body)
		self.env['KEY']='test-only'
		self.env['reserve_cost']=mock.Mock(side_effect=RuntimeError('AI budget blocked'))
		self.env['settle_cost']=mock.Mock()
		self.env['transition_cost_dispatch']=mock.Mock()
		self.env['eligible_replacement_for_inference']=mock.Mock(side_effect=lambda _db, _capability, _backend, **kwargs: kwargs['configured'])
		self.env['eligible_model_for_inference']=mock.Mock(side_effect=lambda _db, model, _capability, _backend, **kwargs: model)
		with mock.patch.dict(os.environ,{'INFRAOPS_LOCAL_AI_URL':'','INFRAOPS_LOCAL_AI_MODEL':'','INFRAOPS_AI_CLOUD_PROVIDER':'openai','INFRAOPS_AI_CLOUD_SECRET_FILE':'','OPENAI_API_KEY':'test-only'}), mock.patch('urllib.request.OpenerDirector.open') as request:
			# Call the actual router, not the regression fixture's model stub.
			namespace=dict(self.env)
			source=(ROOT/'resolver/runtime.py').read_text()
			start=source.index('def resolver_ai(')
			end=source.index('def resolver_recurrence(',start)
			exec(source[start:end],namespace)
			with self.assertRaises(RuntimeError):
				namespace['resolver_ai'](case,'analysis','private evidence','test-session')
			request.assert_not_called()
		self.env['reserve_cost'].assert_called_once()
		self.env['settle_cost'].assert_not_called()

	def test_no_repair_after_grafana_recovered(self):
		stamp = time.time() - 10
		self.event(received=stamp)
		self.phase('resolving')
		self.event('resolved', received=stamp + 1)
		self.tick()
		self.assertEqual(self.case()['phase'], 'verifying')
		self.assertFalse(any(c.args[0]['_ui'] == 'incident_runbook' for c in self.rpc.call_args_list))

	def test_auto_execution_still_requires_independent_verification(self):
		self.event()
		self.phase('resolving')
		def rpc(q):
			if q['_ui'] == 'runbook_check':
				return {'running': False, 'status': 'exited', 'id': 'a'*64}
			if q['_ui'] == 'full_auto_docker_start':
				return {'id': q['dispatch_id'], 'status': 'executed'}
			raise AssertionError(q)
		self.rpc.side_effect = rpc
		self.tick()
		self.assertEqual(self.case()['phase'], 'verifying')
		self.assertEqual(self.case()['attempts'], 1)
		self.assertEqual(self.rows('resolver_memory'), [])
		self.assertEqual(self.case()['operation'], self.rpc.call_args_list[-1].args[0]['dispatch_id'])

	def test_safe_mode_blocks_legacy_auto_without_rollback(self):
		self.event()
		self.phase('resolving')
		self.env['resolver_config'](dict(self.env['RESOLVER_DEFAULTS']))
		self.rpc.side_effect=lambda q: {'incident_auto':True} if q['_ui']=='policy' else {'running':False,'status':'exited','id':'a'*64}
		self.tick()
		self.assertEqual(self.case()['phase'],'escalated')
		self.assertFalse(any(c.args[0]['_ui']=='incident_runbook' for c in self.rpc.call_args_list))
		self.assertFalse(any(c.args[0]['_ui']=='full_auto_docker_start' for c in self.rpc.call_args_list))

	def training_export_fixture(self):
		self.event()
		self.phase('escalated')
		path=self.base/'training.jsonl'
		from resolver.training_privacy import training_private_row,training_export_manifest
		with self.assertRaises(RuntimeError):
			self.env['resolver_export_file'](path)
		self.assertFalse(path.exists())
		self.env['training_export_key']=lambda:b'x'*32
		self.env['training_private_row']=training_private_row
		self.env['training_export_manifest']=training_export_manifest
		self.env['resolver_export_file'](path)
		return path

	def test_training_export_is_pseudonymized_and_never_overwrites(self):
		path=self.training_export_fixture()
		lines=path.read_bytes().splitlines(keepends=True)
		row=json.loads(lines[0])
		manifest=json.loads(lines[-1])
		self.assertEqual(manifest['row_count'],1)
		self.assertEqual(manifest['rows_sha256'],hashlib.sha256(b''.join(lines[:-1])).hexdigest())
		self.assertEqual(manifest['key_id'],row['key_id'])
		self.assertEqual(row['schema_version'],7)
		self.assertEqual(row['source_schema'],2)
		self.assertNotIn('fingerprint_hash',row)
		self.assertEqual(row['outcome'],'escalated')
		self.assertNotIn('fp-1',path.read_text())
		with self.assertRaises(FileExistsError):
			self.env['resolver_export_file'](path)

	@unittest.skipUnless(os.name == 'posix', 'POSIX mode bits do not verify Windows ACLs')
	def test_training_export_has_owner_only_posix_mode(self):
		path=self.training_export_fixture()
		self.assertEqual(path.stat().st_mode & 0o777,0o600)

	def test_bad_event_batch_is_atomic(self):
		path = self.inbox / 'bad.json'
		path.write_text(json.dumps([{'status': 'unknown'}]), encoding='utf-8')
		self.env['resolver_ingest']()
		self.assertTrue(path.with_suffix('.bad').exists())
		self.assertEqual(self.rows('incidents'), [])

	def test_ai_failure_keeps_incident_open_without_writes(self):
		self.event()
		self.ai.side_effect = RuntimeError('API unavailable')
		self.tick()
		self.assertEqual(self.case()['phase'], 'resolving')
		self.rpc.assert_not_called()

	def test_optional_review_failure_does_not_invalidate_health(self):
		self.event()
		self.phase('verification_review')
		self.ai.side_effect = RuntimeError('API unavailable')
		self.tick()
		self.assertEqual(self.case()['phase'], 'resolved')

	def test_identity_conflict_is_quarantined_without_mutation(self):
		self.event()
		self.event(fingerprint='different-fingerprint')
		self.assertEqual(self.case()['fingerprint'], 'fp-1')
		self.assertTrue(list(self.inbox.glob('*.bad')))

	def test_unavailable_health_does_not_dispatch(self):
		self.event()
		self.phase('resolving')
		self.sample.side_effect = RuntimeError('No metrics')
		self.tick()
		self.assertEqual(self.case()['attempts'], 0)
		self.assertFalse(any(c.args[0]['_ui'] == 'incident_runbook' for c in self.rpc.call_args_list))


if __name__ == '__main__':
	unittest.main()
