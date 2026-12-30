"""Atomic and idempotent settlement of the existing ai_cost ledger."""
import ast
import calendar
import datetime
import io
import json
import math
import os
import sqlite3
import tempfile
import threading
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
TEST_TARIFF_SOURCE = 'https://pricing.example.test/openai'


def test_tariff_policy(model, rates=(1, 0.1, 2), version='openai-test-v1'):
	return {
		'RATES': {model: rates},
		'TARIFF_SOURCE_URL': TEST_TARIFF_SOURCE,
		'TARIFF_CATALOG': {('openai', version, model): (*rates, TEST_TARIFF_SOURCE)},
		'ACTIVE_PROVIDER_TARIFFS': {('openai', model): version},
	}


class AiCostSettlementTests(unittest.TestCase):
	@classmethod
	def setUpClass(cls):
		from scripts.release_agent_artifact import generate_release_agent_v2381

		sources = {
			'source': (ROOT / 'source' / 'app.py').read_text(encoding='utf-8'),
			'generated': generate_release_agent_v2381()['agent'],
		}
		cls.nodes = {}
		for name, source in sources.items():
			tree = ast.parse(source)
			cls.nodes[name] = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'settle_cost'][-1]

	def setUp(self):
		temp = tempfile.TemporaryDirectory()
		self.addCleanup(temp.cleanup)
		self.database = str(Path(temp.name) / 'cost.sqlite')
		with closing(sqlite3.connect(self.database)) as db, db:
			db.execute('CREATE TABLE ai_cost (id TEXT PRIMARY KEY, model TEXT, input INTEGER, cached INTEGER, output INTEGER, usd REAL, state TEXT, tariff_snapshot TEXT)')

	def insert_reservation(self, ident):
		snapshot=json.dumps(['provider-tariff-v1','openai','openai-test-v1','model',1,0.1,2,TEST_TARIFF_SOURCE],separators=(',',':'))
		with closing(sqlite3.connect(self.database)) as db, db:
			db.execute('INSERT INTO ai_cost VALUES (?,?,0,0,0,?,?,?)', (ident, 'model', 0.5, 'reserved', snapshot))

	def settle_function(self, name):
		namespace = {'sqlite3': sqlite3, 'DB': self.database, **test_tariff_policy('model')}
		exec(compile(ast.Module(body=[self.nodes[name]], type_ignores=[]), '<settlement>', 'exec'), namespace)
		return namespace['settle_cost']

	def row(self, ident):
		with closing(sqlite3.connect(self.database)) as db:
			return db.execute('SELECT input,cached,output,usd,state FROM ai_cost WHERE id=?', (ident,)).fetchone()

	def test_unknown_invalid_and_duplicate_settlement(self):
		for name in self.nodes:
			with self.subTest(runtime=name):
				self.insert_reservation(name)
				settle = self.settle_function(name)
				self.assertEqual(settle(name, {}), 'reconciliation_required')
				for invalid in (None, {}, {'input_tokens': True, 'output_tokens': 2},
								{'input_tokens': -1, 'output_tokens': 2},
								{'input_tokens': 1, 'output_tokens': 2, 'input_tokens_details': {'cached_tokens': 2}}):
					with self.assertRaises(ValueError):
						settle(name, {'usage': invalid})
					self.assertEqual(self.row(name), (0, 0, 0, 0.5, 'reserved'))
				usage = {'usage': {'input_tokens': 4, 'output_tokens': 6}}
				self.assertEqual(settle(name, usage), 'measured')
				measured = self.row(name)
				self.assertEqual(settle(name, usage), 'measured')
				with self.assertRaisesRegex(ValueError, 'cost_settlement_conflict'):
					settle(name, {'usage': {'input_tokens': 0, 'output_tokens': 0}})
				self.assertEqual(self.row(name), measured)
				with self.assertRaisesRegex(ValueError, 'cost_reservation_not_found'):
					settle('missing', usage)
				with self.assertRaisesRegex(ValueError, 'cost_settlement_already_measured'):
					settle(name, {})

	def test_unverified_service_tier_preserves_reservation(self):
		for name in self.nodes:
			with self.subTest(runtime=name):
				self.insert_reservation(name)
				settle=self.settle_function(name)
				usage={'input_tokens':2,'output_tokens':1}
				for tier in ('priority','flex','auto',None,False):
					with self.subTest(tier=tier), self.assertRaisesRegex(ValueError,'cost_service_tier_unverified'):
						settle(name,{'usage':usage,'service_tier':tier})
					self.assertEqual(self.row(name),(0,0,0,0.5,'reserved'))
				self.assertEqual(settle(name,{'usage':usage,'service_tier':'default'}),'measured')

	def test_unknown_tariff_and_unexpected_state_preserve_reservation(self):
		for name in self.nodes:
			with self.subTest(runtime=name):
				ident = 'invalid-' + name
				self.insert_reservation(ident)
				settle = self.settle_function(name)
				usage = {'usage': {'input_tokens': 2, 'output_tokens': 3}}
				with closing(sqlite3.connect(self.database)) as db, db:
					db.execute('UPDATE ai_cost SET model=? WHERE id=?', ('unknown', ident))
				with self.assertRaisesRegex(ValueError, 'cost_tariff_(?:snapshot_)?unavailable'):
					settle(ident, usage)
				self.assertEqual(self.row(ident), (0, 0, 0, 0.5, 'reserved'))
				with closing(sqlite3.connect(self.database)) as db, db:
					db.execute('UPDATE ai_cost SET state=? WHERE id=?', ('unexpected', ident))
				for response in ({}, usage):
					with self.assertRaisesRegex(ValueError, 'invalid_cost_reservation_state'):
						settle(ident, response)
				self.assertEqual(self.row(ident), (0, 0, 0, 0.5, 'unexpected'))

	def test_partial_operation_schema_cannot_settle_keyed_reservation(self):
		with closing(sqlite3.connect(self.database)) as db,db:
			db.execute('ALTER TABLE ai_cost ADD COLUMN operation_id TEXT')
		for name in self.nodes:
			with self.subTest(runtime=name):
				with closing(sqlite3.connect(self.database)) as db,db:
					db.execute('INSERT INTO ai_cost (id,model,input,cached,output,usd,state,operation_id) VALUES (?,?,0,0,0,?,?,?)',(name,'model',0.5,'reserved','resolver:'+'a'*64))
				with self.assertRaisesRegex(ValueError,'cost_dispatch_not_started'):
					self.settle_function(name)(name,{'usage':{'input_tokens':2,'output_tokens':1}})
				self.assertEqual(self.row(name),(0,0,0,0.5,'reserved'))

	def test_competing_settlements_do_not_overwrite_winner(self):
		for name in self.nodes:
			with self.subTest(runtime=name):
				ident = 'concurrent-' + name
				self.insert_reservation(ident)
				settle = self.settle_function(name)
				barrier = threading.Barrier(2)
				def execute(tokens):
					barrier.wait(timeout=10)
					try:
						return settle(ident, {'usage': {'input_tokens': tokens, 'output_tokens': 1}})
					except ValueError as exc:
						return str(exc)
				with ThreadPoolExecutor(max_workers=2) as pool:
					futures = [pool.submit(execute, tokens) for tokens in (1, 9)]
					outcomes = [future.result(timeout=30) for future in futures]
				self.assertCountEqual(outcomes, ['measured', 'cost_settlement_conflict'])
				row = self.row(ident)
				self.assertIn(row[0], (1, 9))
				self.assertEqual(row[2], 1)
				self.assertEqual(row[4], 'measured')
				self.assertAlmostEqual(row[3], (row[0] + 2) / 1000000)

	def test_concurrent_identical_settlement_is_idempotent(self):
		for name in self.nodes:
			with self.subTest(runtime=name):
				ident = 'same-' + name
				self.insert_reservation(ident)
				settle = self.settle_function(name)
				barrier = threading.Barrier(2)
				def execute():
					barrier.wait(timeout=10)
					return settle(ident, {'usage': {'input_tokens': 5, 'output_tokens': 2}})
				with ThreadPoolExecutor(max_workers=2) as pool:
					futures = [pool.submit(execute) for _ in range(2)]
					self.assertEqual([future.result(timeout=30) for future in futures], ['measured', 'measured'])
				self.assertEqual(self.row(ident), (5, 0, 2, 0.000009, 'measured'))


class AiCostReservationTests(unittest.TestCase):
	@classmethod
	def setUpClass(cls):
		from scripts.release_agent_artifact import generate_release_agent_v238
		sources = {'source': (ROOT / 'source' / 'app.py').read_text(encoding='utf-8'),
				   'generated': generate_release_agent_v238()['agent']}
		cls.nodes = {}
		cls.overviews = {}
		cls.settlements = {}
		cls.transitions = {}
		cls.reconciliations = {}
		cls.histories = {}
		cls.handlers = {}
		for name, source in sources.items():
			tree = ast.parse(source)
			cls.nodes[name] = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'reserve_cost'][-1]
			cls.transitions[name] = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'transition_cost_dispatch'][-1]
			cls.reconciliations[name] = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'reconcile_undispatched_cost'][-1]
			cls.histories[name] = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'cost_reconciliation_history'][-1]
			handler = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'Handler'][-1]
			cls.handlers[name] = [node for node in handler.body if isinstance(node, ast.FunctionDef) and node.name == 'do_POST'][-1]
			cls.overviews[name] = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'cost_overview'][-1]
			cls.settlements[name] = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'settle_cost'][-1]

	def setUp(self):
		temp = tempfile.TemporaryDirectory()
		self.addCleanup(temp.cleanup)
		self.database = str(Path(temp.name) / 'cost.sqlite')
		with closing(sqlite3.connect(self.database)) as db, db:
			db.execute('CREATE TABLE ai_cost (id TEXT PRIMARY KEY, ts REAL, session TEXT, kind TEXT, model TEXT, input INTEGER, cached INTEGER, output INTEGER, usd REAL, state TEXT)')
			db.execute('CREATE TABLE usage (ts REAL)')
			db.execute('CREATE TABLE incidents (session TEXT)')

	def reserve_function(self, name, limit=1.0, *, day=0, month=0, settings_override=None):
		settings = {'calls': 500, 'daily': limit, 'monthly': limit, 'incident': limit, 'prior_today_usd': 0, 'prior_month_usd': 0}
		settings.update(settings_override or {})
		def cost_sum(db, where='', args=()):
			return db.execute('SELECT COALESCE(SUM(usd),0) FROM ai_cost ' + where, args).fetchone()[0]
		namespace = {'sqlite3':sqlite3, 'DB':self.database, **test_tariff_policy('model'),
					 'json':json, 'math':math, 'uuid':uuid, 'time':time,
					 'periods':lambda: (None, day, month), 'budget_settings':lambda db:settings, 'cost_sum':cost_sum}
		exec(compile(ast.Module(body=[self.nodes[name]], type_ignores=[]), '<reservation>', 'exec'), namespace)
		return namespace['reserve_cost']

	def test_invalid_payload_cannot_create_negative_or_nonfinite_reservation(self):
		for name in self.nodes:
			reserve = self.reserve_function(name)
			for value in (None, True, 0, -10000, 1.5, '100', 10**400):
				with self.subTest(runtime=name, value=str(value)[:20]), self.assertRaises(ValueError):
					reserve({'model':'model', 'max_output_tokens':value}, 'session', True)
			for payload in (None, {}, {'model':'model', 'max_output_tokens':1, 'data':float('nan')}):
				with self.assertRaises(ValueError):
					reserve(payload, 'session', True)
		with closing(sqlite3.connect(self.database)) as db:
			self.assertEqual(db.execute('SELECT COUNT(*) FROM ai_cost').fetchone()[0], 0)
			self.assertEqual(db.execute('SELECT COUNT(*) FROM usage').fetchone()[0], 0)

	def test_foreign_provider_cannot_use_openai_model_tariff(self):
		for name in self.nodes:
			reserve = self.reserve_function(name)
			for provider in ('anthropic', 'gemini', 'unknown', '', None):
				with self.subTest(runtime=name, provider=provider), self.assertRaisesRegex(RuntimeError, 'Provider has no verified local tariff'):
					reserve({'model':'model', 'max_output_tokens':100}, 'session', True, provider=provider)
			with closing(sqlite3.connect(self.database)) as db:
				self.assertEqual(db.execute('SELECT COUNT(*) FROM ai_cost').fetchone()[0], 0)
				self.assertEqual(db.execute('SELECT COUNT(*) FROM usage').fetchone()[0], 0)
			reserve({'model':'model', 'max_output_tokens':100}, 'session', True, provider='openai')
			with closing(sqlite3.connect(self.database)) as db, db:
				self.assertEqual(db.execute('SELECT COUNT(*) FROM ai_cost').fetchone()[0], 1)
				db.execute('DELETE FROM ai_cost')
				db.execute('DELETE FROM usage')

	def test_operation_claims_are_atomic_durable_and_legacy_safe(self):
		payload = {'model':'model', 'max_output_tokens':100}
		for name in self.nodes:
			with self.subTest(runtime=name):
				reserve = self.reserve_function(name)
				key = 'resolver:' + ('a' if name == 'source' else 'b') * 64
				barrier = threading.Barrier(2)
				def attempt():
					barrier.wait(timeout=10)
					try:
						return reserve(payload, name, True, operation_id=key)
					except RuntimeError as exc:
						return str(exc)
				with ThreadPoolExecutor(max_workers=2) as pool:
					outcomes = list(pool.map(lambda _: attempt(), range(2)))
				self.assertEqual(outcomes.count('AI operation already reserved; reconciliation required'), 1)
				reservation = next(value for value in outcomes if value != 'AI operation already reserved; reconciliation required')
				settle_env = {'sqlite3':sqlite3, 'DB':self.database, **test_tariff_policy('model'), 'json':json, 'math':math}
				exec(compile(ast.Module(body=[self.settlements[name],self.transitions[name]],type_ignores=[]),'<settlement>','exec'),settle_env)
				settle_env['transition_cost_dispatch'](reservation,'started')
				self.assertEqual(settle_env['settle_cost'](reservation, {'usage':{'input_tokens':2,'output_tokens':1}}), 'measured')
				with self.assertRaisesRegex(RuntimeError, 'AI operation already reserved'):
					self.reserve_function(name)(payload, 'different-session', True, operation_id=key)
				with closing(sqlite3.connect(self.database)) as db:
					self.assertEqual(db.execute('SELECT count(*) FROM ai_cost WHERE operation_id=?', (key,)).fetchone()[0], 1)
					self.assertEqual(db.execute('SELECT count(*) FROM usage').fetchone()[0], 1)
				with closing(sqlite3.connect(self.database)) as db, db:
					db.execute('DELETE FROM ai_cost')
					db.execute('DELETE FROM usage')
				reserve(payload, name, True)
				with self.assertRaisesRegex(RuntimeError, 'Legacy AI operation history is ambiguous'):
					reserve(payload, name, True, operation_id=key)
				for invalid in ('', 'resolver:'+'z'*64, True):
					with self.assertRaisesRegex(ValueError, 'invalid_cost_operation_id'):
						reserve(payload, name, True, operation_id=invalid)
				with self.assertRaisesRegex(ValueError, 'invalid_cost_operation_context'):
					reserve(payload, '', True, operation_id=key)
				with closing(sqlite3.connect(self.database)) as db, db:
					self.assertEqual(db.execute('SELECT count(*) FROM ai_cost').fetchone()[0], 1)
					db.execute('DELETE FROM ai_cost')
					db.execute('DELETE FROM usage')

	def test_keyed_settlement_requires_started_dispatch(self):
		usage={'usage':{'input_tokens':2,'output_tokens':1}}
		for name in self.nodes:
			with self.subTest(runtime=name):
				reserve=self.reserve_function(name)
				ident=reserve({'model':'model','max_output_tokens':100},name,True,operation_id='resolver:'+'a'*64)
				env={'sqlite3':sqlite3,'DB':self.database,**test_tariff_policy('model'),'json':json,'math':math}
				exec(compile(ast.Module(body=[self.settlements[name],self.transitions[name]],type_ignores=[]),'<settlement>','exec'),env)
				for dispatch in ('reserved','not_dispatched',None):
					with closing(sqlite3.connect(self.database)) as db,db:
						db.execute('UPDATE ai_cost SET dispatch_state=? WHERE id=?',(dispatch,ident))
						original=db.execute('SELECT state,usd FROM ai_cost WHERE id=?',(ident,)).fetchone()
					for response in (usage,{}):
						with self.assertRaisesRegex(ValueError,'cost_dispatch_not_started'):
							env['settle_cost'](ident,response)
					with closing(sqlite3.connect(self.database)) as db:
						self.assertEqual(db.execute('SELECT state,usd FROM ai_cost WHERE id=?',(ident,)).fetchone(),original)
				with closing(sqlite3.connect(self.database)) as db,db:
					db.execute("UPDATE ai_cost SET dispatch_state='reserved' WHERE id=?",(ident,))
				env['transition_cost_dispatch'](ident,'started')
				self.assertEqual(env['settle_cost'](ident,{}),'reconciliation_required')
				self.assertEqual(env['settle_cost'](ident,usage),'measured')
				self.assertEqual(env['settle_cost'](ident,usage),'measured')
				with closing(sqlite3.connect(self.database)) as db,db:
					db.execute('DELETE FROM ai_cost')
					db.execute('DELETE FROM usage')

	def test_completed_unknown_retains_exposure_and_allows_later_usage(self):
		for name in self.nodes:
			with self.subTest(runtime=name):
				reserve=self.reserve_function(name)
				key='resolver:'+'a'*64
				ident=reserve({'model':'model','max_output_tokens':100},name,True,operation_id=key)
				env={'sqlite3':sqlite3,'DB':self.database,**test_tariff_policy('model'),'json':json,'time':time,'math':math}
				exec(compile(ast.Module(body=[self.transitions[name],self.settlements[name],self.reconciliations[name]],type_ignores=[]),'<ledger>','exec'),env)
				transition=env['transition_cost_dispatch']
				with self.assertRaisesRegex(RuntimeError,'reservation is not available'):
					transition(ident,'completed_unknown')
				transition(ident,'started')
				self.assertEqual(transition(ident,'completed_unknown'),'completed_unknown')
				with closing(sqlite3.connect(self.database)) as db:
					state,dispatch,amount=db.execute('SELECT state,dispatch_state,usd FROM ai_cost WHERE id=?',(ident,)).fetchone()
				self.assertEqual((state,dispatch),('reserved','completed_unknown'))
				self.assertGreater(amount,0)
				with self.assertRaisesRegex(ValueError,'cost_non_dispatch_not_proven'):
					env['reconcile_undispatched_cost'](ident,'reviewed')
				with self.assertRaisesRegex(RuntimeError,'AI operation already reserved'):
					reserve({'model':'model','max_output_tokens':100},name,True,operation_id=key)
				self.assertEqual(env['settle_cost'](ident,{}),'reconciliation_required')
				usage={'usage':{'input_tokens':4,'output_tokens':2}}
				self.assertEqual(env['settle_cost'](ident,usage),'measured')
				self.assertEqual(env['settle_cost'](ident,usage),'measured')
				with self.assertRaisesRegex(ValueError,'cost_settlement_conflict'):
					env['settle_cost'](ident,{'usage':{'input_tokens':5,'output_tokens':2}})
				with closing(sqlite3.connect(self.database)) as db,db:
					self.assertEqual(db.execute('SELECT state,dispatch_state FROM ai_cost WHERE id=?',(ident,)).fetchone(),('measured','completed_unknown'))
					db.execute('DELETE FROM ai_cost')
					db.execute('DELETE FROM usage')

	def test_completed_unknown_and_settlement_are_serialized(self):
		for name in self.nodes:
			with self.subTest(runtime=name):
				ident=self.reserve_function(name)({'model':'model','max_output_tokens':100},name,True,operation_id='resolver:'+'a'*64)
				env={'sqlite3':sqlite3,'DB':self.database,**test_tariff_policy('model'),'json':json,'math':math}
				exec(compile(ast.Module(body=[self.transitions[name],self.settlements[name]],type_ignores=[]),'<ledger>','exec'),env)
				env['transition_cost_dispatch'](ident,'started')
				barrier=threading.Barrier(2)
				def run(action):
					barrier.wait(timeout=10)
					try:
						return env['transition_cost_dispatch'](ident,'completed_unknown') if action=='unknown' else env['settle_cost'](ident,{'usage':{'input_tokens':4,'output_tokens':2}})
					except RuntimeError as exc:
						return str(exc)
				with ThreadPoolExecutor(max_workers=2) as pool:
					unknown,measured=list(pool.map(run,('unknown','settle')))
				self.assertIn(unknown,('completed_unknown','AI dispatch reservation is not available'))
				self.assertEqual(measured,'measured')
				with closing(sqlite3.connect(self.database)) as db,db:
					state,dispatch=db.execute('SELECT state,dispatch_state FROM ai_cost WHERE id=?',(ident,)).fetchone()
					self.assertEqual(state,'measured')
					self.assertIn(dispatch,('started','completed_unknown'))
					db.execute('DELETE FROM ai_cost')
					db.execute('DELETE FROM usage')

	def test_versioned_tariff_snapshot_survives_rate_changes_and_rejects_tampering(self):
		usage={'usage':{'input_tokens':10,'input_tokens_details':{'cached_tokens':2},'output_tokens':3}}
		for name in ('source',):
			with self.subTest(runtime=name):
				reserve=self.reserve_function(name)
				ident=reserve({'model':'model','max_output_tokens':100},name,True,operation_id='resolver:'+'a'*64)
				env={'sqlite3':sqlite3,'DB':self.database,**test_tariff_policy('model'),'json':json,'math':math}
				exec(compile(ast.Module(body=[self.settlements[name],self.transitions[name]],type_ignores=[]),'<settlement>','exec'),env)
				env['transition_cost_dispatch'](ident,'started')
				with closing(sqlite3.connect(self.database)) as db:
					snapshot,amount=db.execute('SELECT tariff_snapshot,usd FROM ai_cost WHERE id=?',(ident,)).fetchone()
				expected=['provider-tariff-v1','openai','openai-test-v1','model',1,0.1,2,TEST_TARIFF_SOURCE]
				self.assertEqual(json.loads(snapshot),expected)
				invalid_snapshots=(
					None,'not json','[]',
					json.dumps(['provider-tariff-v1','anthropic','openai-test-v1','model',1,0.1,2,TEST_TARIFF_SOURCE]),
					json.dumps(['provider-tariff-v1','openai','openai-test-v1','other',1,0.1,2,TEST_TARIFF_SOURCE]),
					json.dumps(['provider-tariff-v1','openai','unknown-version','model',1,0.1,2,TEST_TARIFF_SOURCE]),
					json.dumps(['provider-tariff-v1','openai','openai-test-v1','model',9,0.1,2,TEST_TARIFF_SOURCE]),
					json.dumps(['provider-tariff-v1','openai','openai-test-v1','model',True,0.1,2,TEST_TARIFF_SOURCE]),
					json.dumps(['provider-tariff-v1','openai','openai-test-v1','model',1,0.1,2,'https://attacker.invalid']),
					json.dumps(['provider-tariff-v1','openai','openai-test-v1','model',float('nan'),0.1,2,TEST_TARIFF_SOURCE]),
				)
				for invalid in invalid_snapshots:
					with closing(sqlite3.connect(self.database)) as db,db:
						db.execute("UPDATE ai_cost SET tariff_snapshot=?,dispatch_state='reserved',state='reserved',input=0,cached=0,output=0 WHERE id=?",(invalid,ident))
					with self.assertRaisesRegex(RuntimeError,'AI dispatch tariff snapshot unavailable'):
						env['transition_cost_dispatch'](ident,'started')
					with closing(sqlite3.connect(self.database)) as db,db:
						db.execute("UPDATE ai_cost SET dispatch_state='started' WHERE id=?",(ident,))
					with self.assertRaisesRegex(ValueError,'cost_tariff_snapshot_unavailable'):
						env['settle_cost'](ident,usage)
					with closing(sqlite3.connect(self.database)) as db:
						self.assertEqual(db.execute('SELECT state,usd FROM ai_cost WHERE id=?',(ident,)).fetchone(),('reserved',amount))
				with closing(sqlite3.connect(self.database)) as db,db:
					db.execute('UPDATE ai_cost SET tariff_snapshot=? WHERE id=?',(snapshot,ident))
				env['ACTIVE_PROVIDER_TARIFFS'][('openai','model')]='openai-test-v2'
				env['TARIFF_CATALOG'][('openai','openai-test-v2','model')]=(99,99,99,TEST_TARIFF_SOURCE)
				self.assertEqual(env['settle_cost'](ident,usage),'measured')
				self.assertEqual(env['settle_cost'](ident,usage),'measured')
				with closing(sqlite3.connect(self.database)) as db,db:
					self.assertAlmostEqual(db.execute('SELECT usd FROM ai_cost WHERE id=?',(ident,)).fetchone()[0],14.2/1000000)
					db.execute('DELETE FROM ai_cost')
					db.execute('DELETE FROM usage')

	def test_unkeyed_tariff_snapshot_is_immutable_and_legacy_missing_snapshot_fails_closed(self):
		name='source'
		reserve=self.reserve_function(name)
		ident=reserve({'model':'model','max_output_tokens':100},'session',True)
		with closing(sqlite3.connect(self.database)) as db:
			columns={row[1] for row in db.execute('PRAGMA table_info(ai_cost)')}
			self.assertIn('tariff_snapshot',columns)
			self.assertNotIn('operation_id',columns)
			snapshot,estimate=db.execute('SELECT tariff_snapshot,usd FROM ai_cost WHERE id=?',(ident,)).fetchone()
		env={'sqlite3':sqlite3,'DB':self.database,**test_tariff_policy('model'),'json':json,'math':math}
		exec(compile(ast.Module(body=[self.settlements[name]],type_ignores=[]),'<settlement>','exec'),env)
		env['ACTIVE_PROVIDER_TARIFFS'][('openai','model')]='openai-test-v2'
		env['TARIFF_CATALOG'][('openai','openai-test-v2','model')]=(99,99,99,TEST_TARIFF_SOURCE)
		usage={'usage':{'input_tokens':4,'output_tokens':2}}
		self.assertEqual(env['settle_cost'](ident,usage),'measured')
		with closing(sqlite3.connect(self.database)) as db,db:
			self.assertAlmostEqual(db.execute('SELECT usd FROM ai_cost WHERE id=?',(ident,)).fetchone()[0],8/1000000)
			db.execute("UPDATE ai_cost SET state='reserved',input=0,cached=0,output=0,usd=?,tariff_snapshot=NULL WHERE id=?",(estimate,ident))
		with self.assertRaisesRegex(ValueError,'cost_tariff_snapshot_unavailable'):
			env['settle_cost'](ident,usage)
		with closing(sqlite3.connect(self.database)) as db:
			self.assertEqual(db.execute('SELECT state,usd FROM ai_cost WHERE id=?',(ident,)).fetchone(),('reserved',estimate))

	def test_missing_snapshot_prevents_dispatch_but_allows_non_dispatch(self):
		for name in ('source',):
			with self.subTest(runtime=name):
				ident=self.reserve_function(name)({'model':'model','max_output_tokens':100},name,True,operation_id='resolver:'+'a'*64)
				env={'sqlite3':sqlite3,'DB':self.database,**test_tariff_policy('model'),'json':json,'math':math}
				exec(compile(ast.Module(body=[self.transitions[name]],type_ignores=[]),'<transition>','exec'),env)
				with closing(sqlite3.connect(self.database)) as db,db:
					db.execute('UPDATE ai_cost SET tariff_snapshot=NULL WHERE id=?',(ident,))
				with self.assertRaisesRegex(RuntimeError,'AI dispatch tariff snapshot unavailable'):
					env['transition_cost_dispatch'](ident,'started')
				self.assertEqual(env['transition_cost_dispatch'](ident,'not_dispatched'),'not_dispatched')
				with closing(sqlite3.connect(self.database)) as db,db:
					self.assertEqual(db.execute('SELECT state,dispatch_state FROM ai_cost WHERE id=?',(ident,)).fetchone(),('reserved','not_dispatched'))
					db.execute('DELETE FROM ai_cost')
					db.execute('DELETE FROM usage')

	def test_pre_snapshot_database_remains_conservative(self):
		for name in self.nodes:
			with self.subTest(runtime=name), tempfile.TemporaryDirectory() as folder:
				database=str(Path(folder)/'old.sqlite')
				with closing(sqlite3.connect(database)) as db,db:
					db.execute('CREATE TABLE ai_cost (id TEXT PRIMARY KEY, model TEXT, input INTEGER, cached INTEGER, output INTEGER, usd REAL, state TEXT, operation_id TEXT, dispatch_state TEXT)')
					db.execute('INSERT INTO ai_cost VALUES (?,?,0,0,0,?,?,?,?)',('old','model',0.5,'reserved','resolver:'+'a'*64,'reserved'))
				env={'sqlite3':sqlite3,'DB':database,**test_tariff_policy('model'),'json':json,'math':math}
				exec(compile(ast.Module(body=[self.transitions[name],self.settlements[name]],type_ignores=[]),'<old-ledger>','exec'),env)
				with self.assertRaisesRegex(RuntimeError,'AI dispatch tariff snapshot unavailable'):
					env['transition_cost_dispatch']('old','started')
				with closing(sqlite3.connect(database)) as db,db:
					db.execute("UPDATE ai_cost SET dispatch_state='started' WHERE id='old'")
				with self.assertRaisesRegex(ValueError,'cost_tariff_snapshot_unavailable'):
					env['settle_cost']('old',{'usage':{'input_tokens':2,'output_tokens':1}})
				with closing(sqlite3.connect(database)) as db:
					self.assertEqual(db.execute('SELECT state,usd FROM ai_cost').fetchone(),('reserved',0.5))

	def test_competing_dispatch_transitions_are_fenced_and_retain_exposure(self):
		for name in self.nodes:
			with self.subTest(runtime=name):
				reserve=self.reserve_function(name)
				ident=reserve({'model':'model','max_output_tokens':100},name,True,operation_id='resolver:'+'a'*64)
				env={'sqlite3':sqlite3,'DB':self.database,**test_tariff_policy('model'),'json':json,'math':math}
				exec(compile(ast.Module(body=[self.transitions[name]],type_ignores=[]),'<dispatch-transition>','exec'),env)
				transition=env['transition_cost_dispatch']
				barrier=threading.Barrier(2)
				def attempt(target):
					barrier.wait(timeout=10)
					try:
						return transition(ident,target)
					except RuntimeError as exc:
						return str(exc)
				with ThreadPoolExecutor(max_workers=2) as pool:
					outcomes=list(pool.map(attempt,('started','not_dispatched')))
				self.assertEqual(outcomes.count('AI dispatch reservation is not available'),1)
				winner=next(value for value in outcomes if value!='AI dispatch reservation is not available')
				with self.assertRaisesRegex(RuntimeError,'AI dispatch reservation is not available'):
					transition(ident,'started')
				with closing(sqlite3.connect(self.database)) as db, db:
					state,dispatch,usd=db.execute('SELECT state,dispatch_state,usd FROM ai_cost WHERE id=?',(ident,)).fetchone()
					self.assertEqual((state,dispatch),('reserved',winner))
					self.assertGreater(usd,0)
					db.execute('DELETE FROM ai_cost')
					db.execute('DELETE FROM usage')

	def test_reconciliation_competes_with_dispatch_and_preserves_audit(self):
		for name in self.nodes:
			with self.subTest(runtime=name):
				reserve=self.reserve_function(name)
				ident=reserve({'model':'model','max_output_tokens':100},name,True,operation_id='resolver:'+'a'*64)
				with closing(sqlite3.connect(self.database)) as db:
					original_usd=db.execute('SELECT usd FROM ai_cost WHERE id=?',(ident,)).fetchone()[0]
				env={'sqlite3':sqlite3,'DB':self.database,**test_tariff_policy('model'),'time':time,'math':math,'json':json}
				exec(compile(ast.Module(body=[self.transitions[name],self.reconciliations[name]],type_ignores=[]),'<reconcile>','exec'),env)
				barrier=threading.Barrier(2)
				def attempt(action):
					barrier.wait(timeout=10)
					try:
						return env['transition_cost_dispatch'](ident,'started') if action=='start' else env['reconcile_undispatched_cost'](ident,'verified by operator')
					except (RuntimeError,ValueError) as exc:
						return str(exc)
				with ThreadPoolExecutor(max_workers=2) as pool:
					start,release=list(pool.map(attempt,('start','release')))
				with closing(sqlite3.connect(self.database)) as db:
					state,dispatch,usd=db.execute('SELECT state,dispatch_state,usd FROM ai_cost WHERE id=?',(ident,)).fetchone()
				if start=='started':
					self.assertEqual(release,'cost_non_dispatch_not_proven')
					self.assertEqual((state,dispatch),('reserved','started'))
					self.assertGreater(usd,0)
				else:
					self.assertEqual(start,'AI dispatch reservation is not available')
					self.assertEqual(release,{'id':ident,'state':'released','replayed':False})
					self.assertEqual((state,dispatch,usd),('released','not_dispatched',0))
					self.assertTrue(env['reconcile_undispatched_cost'](ident,'verified by operator')['replayed'])
					with self.assertRaisesRegex(ValueError,'cost_reconciliation_conflict'):
						env['reconcile_undispatched_cost'](ident,'changed reason')
					with closing(sqlite3.connect(self.database)) as db:
						audit=db.execute('SELECT principal,decision,prior_dispatch_state,reason,reserved_usd,model FROM ai_cost_reconciliation_history WHERE reservation=?',(ident,)).fetchone()
						self.assertEqual(audit[:4],('integration_admin','release_proven_not_dispatched','reserved','verified by operator'))
						self.assertEqual(audit[4],original_usd)
						self.assertEqual(audit[5],'model')
					with self.assertRaisesRegex(RuntimeError,'AI operation already reserved'):
						reserve({'model':'model','max_output_tokens':100},name,True,operation_id='resolver:'+'a'*64)
				with closing(sqlite3.connect(self.database)) as db,db:
					db.execute('DELETE FROM ai_cost')
					db.execute('DELETE FROM usage')
					if db.execute("SELECT 1 FROM sqlite_master WHERE name='ai_cost_reconciliation_history'").fetchone(): db.execute('DELETE FROM ai_cost_reconciliation_history')

	def test_reconciliation_migrates_existing_audit_without_fabrication(self):
		with closing(sqlite3.connect(self.database)) as db,db:
			db.execute('CREATE TABLE ai_cost_reconciliation_history (reservation TEXT PRIMARY KEY, operation_id TEXT NOT NULL, observed REAL NOT NULL, principal TEXT NOT NULL, decision TEXT NOT NULL, prior_dispatch_state TEXT NOT NULL, reason TEXT NOT NULL)')
			db.execute('INSERT INTO ai_cost_reconciliation_history VALUES (?,?,?,?,?,?,?)',('old','op',1,'integration_admin','release_proven_not_dispatched','reserved','historic'))
		for name in self.nodes:
			with self.subTest(runtime=name):
				ident=self.reserve_function(name)({'model':'model','max_output_tokens':100},name,True,operation_id='resolver:'+'a'*64)
				env={'sqlite3':sqlite3,'DB':self.database,'time':time,'math':math}
				exec(compile(ast.Module(body=[self.reconciliations[name]],type_ignores=[]),'<reconcile>','exec'),env)
				env['reconcile_undispatched_cost'](ident,'operator reviewed')
				with closing(sqlite3.connect(self.database)) as db,db:
					self.assertEqual(db.execute('SELECT reserved_usd,model FROM ai_cost_reconciliation_history WHERE reservation=?',('old',)).fetchone(),(None,None))
					amount,model=db.execute('SELECT reserved_usd,model FROM ai_cost_reconciliation_history WHERE reservation=?',(ident,)).fetchone()
					self.assertGreater(amount,0)
					self.assertEqual(model,'model')
					db.execute('DELETE FROM ai_cost')
					db.execute('DELETE FROM usage')

	def test_reconciliation_audit_failure_rolls_back_release(self):
		for name in self.nodes:
			with self.subTest(runtime=name):
				ident=self.reserve_function(name)({'model':'model','max_output_tokens':100},name,True,operation_id='resolver:'+'a'*64)
				with closing(sqlite3.connect(self.database)) as db,db:
					db.execute('CREATE TABLE IF NOT EXISTS ai_cost_reconciliation_history (reservation TEXT PRIMARY KEY, operation_id TEXT NOT NULL, observed REAL NOT NULL, principal TEXT NOT NULL, decision TEXT NOT NULL, prior_dispatch_state TEXT NOT NULL, reason TEXT NOT NULL)')
					db.execute("CREATE TRIGGER reject_cost_audit BEFORE INSERT ON ai_cost_reconciliation_history BEGIN SELECT RAISE(ABORT, 'audit failure'); END")
				env={'sqlite3':sqlite3,'DB':self.database,'time':time,'math':math}
				exec(compile(ast.Module(body=[self.reconciliations[name]],type_ignores=[]),'<reconcile>','exec'),env)
				with self.assertRaisesRegex(sqlite3.IntegrityError,'audit failure'):
					env['reconcile_undispatched_cost'](ident,'operator reason')
				with closing(sqlite3.connect(self.database)) as db,db:
					state,dispatch,usd=db.execute('SELECT state,dispatch_state,usd FROM ai_cost WHERE id=?',(ident,)).fetchone()
					self.assertEqual((state,dispatch),('reserved','reserved'))
					self.assertGreater(usd,0)
					db.execute('DROP TRIGGER reject_cost_audit')
					db.execute('DELETE FROM ai_cost')
					db.execute('DELETE FROM usage')

	def test_reconciliation_requires_admin_and_rejects_ambiguous_evidence(self):
		for name in self.nodes:
			with self.subTest(runtime=name):
				reserve=self.reserve_function(name)
				payload={'model':'model','max_output_tokens':100}
				ident=reserve(payload,name,True,operation_id='resolver:'+'a'*64)
				legacy=reserve(payload,'legacy',True)
				started=reserve(payload,'other',True,operation_id='resolver:'+'b'*64)
				env={'sqlite3':sqlite3,'DB':self.database,**test_tariff_policy('model'),'time':time,'math':math,'json':json,'os':os,'KEY':'test-key'}
				exec(compile(ast.Module(body=[self.transitions[name],self.reconciliations[name],self.histories[name],self.handlers[name]],type_ignores=[]),'<handler>','exec'),env)
				env['transition_cost_dispatch'](started,'started')
				def request(body, token, origin='http://localhost:8090'):
					raw=json.dumps(body).encode()
					responses=[]
					def respond(status,data):
						responses.append((status,json.loads(data)))
					headers=Message()
					headers['Origin']=origin
					headers['Content-Length']=str(len(raw))
					headers['Content-Type']='application/json'
					headers['Authorization']=token
					handler=SimpleNamespace(path='/budget',command='POST',client_address=('127.0.0.1',12345),headers=headers,rfile=io.BytesIO(raw),valid=lambda:True,application_admin_authorized=lambda:True,respond=respond)
					env['do_POST'](handler)
					self.assertEqual(len(responses),1)
					return responses[0]
				body={'action':'release_proven_not_dispatched','id':ident,'reason':'operator reviewed'}
				with patch.dict(os.environ,{'INFRAOPS_INTEGRATION_ADMIN_TOKEN':'x'*32}):
					self.assertEqual(request({'action':'reconciliation_history'},'Bearer invalid')[0],403)
					self.assertEqual(request({'action':'reconciliation_history'},'Bearer '+'x'*32)[1],{'count':0,'truncated':False,'items':[]})
					self.assertEqual(request(body,'Bearer invalid')[0],403)
					self.assertEqual(request(body,'Bearer '+'x'*32,origin='https://invalid.example')[0],403)
					self.assertEqual(request({**body,'id':legacy},'Bearer '+'x'*32)[0],400)
					self.assertEqual(request({**body,'id':started},'Bearer '+'x'*32)[0],400)
					self.assertEqual(request({**body,'reason':'unsafe\nreason'},'Bearer '+'x'*32)[0],400)
					status,result=request(body,'Bearer '+'x'*32)
					self.assertEqual((status,result),(200,{'id':ident,'state':'released','replayed':False}))
					self.assertTrue(request(body,'Bearer '+'x'*32)[1]['replayed'])
					history=request({'action':'reconciliation_history'},'Bearer '+'x'*32)[1]
					self.assertEqual((history['count'],history['truncated']),(1,False))
					self.assertEqual((history['items'][0]['reservation'],history['items'][0]['reason']),(ident,'operator reviewed'))
					self.assertEqual(request({'action':'reconciliation_history','extra':1},'Bearer '+'x'*32)[0],400)
					self.assertEqual(request({**body,'reason':'other'},'Bearer '+'x'*32)[0],400)
				with closing(sqlite3.connect(self.database)) as db,db:
					self.assertEqual(db.execute('SELECT state,dispatch_state FROM ai_cost WHERE id=?',(legacy,)).fetchone(),('reserved',None))
					self.assertEqual(db.execute('SELECT state,dispatch_state FROM ai_cost WHERE id=?',(started,)).fetchone(),('reserved','started'))
					db.execute('DELETE FROM ai_cost')
					db.execute('DELETE FROM usage')
					db.execute('DELETE FROM ai_cost_reconciliation_history')

	def test_reconciliation_history_is_bounded_and_preserves_legacy(self):
		with closing(sqlite3.connect(self.database)) as db,db:
			db.execute('CREATE TABLE ai_cost_reconciliation_history (reservation TEXT PRIMARY KEY, operation_id TEXT NOT NULL, observed REAL NOT NULL, principal TEXT NOT NULL, decision TEXT NOT NULL, prior_dispatch_state TEXT NOT NULL, reason TEXT NOT NULL)')
			db.executemany('INSERT INTO ai_cost_reconciliation_history VALUES (?,?,?,?,?,?,?)',[(str(i),'op',i,'integration_admin','release_proven_not_dispatched','reserved','reason') for i in range(55)])
		for name,node in self.histories.items():
			with self.subTest(runtime=name):
				env={'sqlite3':sqlite3,'DB':self.database}
				exec(compile(ast.Module(body=[node],type_ignores=[]),'<history>','exec'),env)
				result=env['cost_reconciliation_history']()
				self.assertEqual((result['count'],result['truncated'],len(result['items'])),(55,True,50))
				self.assertEqual(result['items'][0]['reservation'],'54')
				self.assertIsNone(result['items'][0]['reserved_usd'])
				self.assertIsNone(result['items'][0]['model'])

	def test_operation_migration_rolls_back_with_reservation_failure(self):
		payload = {'model':'model', 'max_output_tokens':100}
		with closing(sqlite3.connect(self.database)) as db, db:
			db.execute("CREATE TRIGGER reject_operation_usage BEFORE INSERT ON usage BEGIN SELECT RAISE(ABORT, 'injected'); END")
		for name in self.nodes:
			with self.subTest(runtime=name):
				reserve = self.reserve_function(name)
				with self.assertRaisesRegex(sqlite3.IntegrityError, 'injected'):
					reserve(payload, name, True, operation_id='resolver:'+'a'*64)
				with closing(sqlite3.connect(self.database)) as db:
					columns={row[1] for row in db.execute('PRAGMA table_info(ai_cost)')}
					self.assertNotIn('operation_id', columns)
					self.assertNotIn('dispatch_state', columns)
					self.assertNotIn('tariff_snapshot', columns)
					self.assertEqual(db.execute('SELECT count(*) FROM ai_cost').fetchone()[0], 0)

	def test_concurrent_reservations_cannot_overspend(self):
		for name in self.nodes:
			with self.subTest(runtime=name):
				reserve = self.reserve_function(name, limit=0.005)
				barrier = threading.Barrier(2)
				def attempt():
					barrier.wait(timeout=10)
					try:
						return reserve({'model':'model', 'max_output_tokens':100}, name, True)
					except RuntimeError as exc:
						return str(exc)
				with ThreadPoolExecutor(max_workers=2) as pool:
					futures = [pool.submit(attempt) for _ in range(2)]
					results = [f.result(timeout=30) for f in futures]
				self.assertEqual(sum(result.startswith('AI budget blocked:') for result in results), 1)
				with closing(sqlite3.connect(self.database)) as db, db:
					self.assertEqual(db.execute('SELECT COUNT(*) FROM ai_cost').fetchone()[0], 1)
					self.assertEqual(db.execute('SELECT COUNT(*) FROM usage').fetchone()[0], 1)
					db.execute('DELETE FROM ai_cost')
					db.execute('DELETE FROM usage')

	def test_unresolved_reservations_remain_budgeted_across_periods(self):
		for name in self.nodes:
			for expected, settings in (('daily', {'daily':0.005, 'monthly':1.0}), ('monthly', {'daily':1.0, 'monthly':0.005})):
				with self.subTest(runtime=name, limit=expected):
					reserve = self.reserve_function(name, day=200, month=100, settings_override=settings)
					snapshot=json.dumps(['provider-tariff-v1','openai','openai-test-v1','model',1,0.1,2,TEST_TARIFF_SOURCE],separators=(',',':'))
					with closing(sqlite3.connect(self.database)) as db, db:
						columns={row[1] for row in db.execute('PRAGMA table_info(ai_cost)')}
						if 'tariff_snapshot' not in columns:
							db.execute('ALTER TABLE ai_cost ADD COLUMN tariff_snapshot TEXT')
						db.execute('INSERT INTO ai_cost (id,ts,session,kind,model,input,cached,output,usd,state,tariff_snapshot) VALUES (?,?,?,?,?,?,?,?,?,?,?)', ('old', 1, 'other', 'chat', 'model', 0, 0, 0, 0.003, 'reserved', snapshot))
					namespace = {'sqlite3':sqlite3, 'DB':self.database, **test_tariff_policy('model'), 'json':json, 'math':math}
					exec(compile(ast.Module(body=[self.settlements[name]],type_ignores=[]),'<settlement>','exec'),namespace)
					self.assertEqual(namespace['settle_cost']('old', {}), 'reconciliation_required')
					with self.assertRaisesRegex(RuntimeError, 'AI budget blocked: '+expected):
						reserve({'model':'model', 'max_output_tokens':100}, 'session', True)
					with closing(sqlite3.connect(self.database)) as db:
						self.assertEqual(db.execute('SELECT COUNT(*) FROM usage').fetchone()[0], 0)
					self.assertEqual(namespace['settle_cost']('old', {'usage':{'input_tokens':2,'output_tokens':1}}), 'measured')
					reserve({'model':'model', 'max_output_tokens':100}, 'session', True)
					with closing(sqlite3.connect(self.database)) as db, db:
						db.execute('DELETE FROM ai_cost')
						db.execute('DELETE FROM usage')

	def test_overview_discloses_carry_without_double_counting(self):
		now = datetime.datetime(2026, 12, 15, 12, tzinfo=datetime.timezone.utc)
		day = now.replace(hour=0).timestamp()
		month = now.replace(day=1, hour=0).timestamp()
		with closing(sqlite3.connect(self.database)) as db, db:
			db.execute('CREATE TABLE ai_cost_meta (id INTEGER PRIMARY KEY, started REAL)')
			db.execute('INSERT INTO ai_cost_meta VALUES (1,?)', (month,))
			for ident, ts, usd, state in (('old',month-1,2.0,'reserved'), ('earlier',day-1,3.0,'reserved'),
					('today',day+1,4.0,'reserved'), ('measured',day+2,1.0,'measured'), ('past',month-2,8.0,'measured')):
				db.execute('INSERT INTO ai_cost VALUES (?,?,?,?,?,?,?,?,?,?)', (ident,ts,'session','chat','model',0,0,0,usd,state))
		settings = {'monthly':20.0, 'prior_today_usd':0.0, 'prior_month_usd':0.0}
		def cost_sum(db, where='', args=()):
			return db.execute('SELECT COALESCE(SUM(usd),0) FROM ai_cost ' + where, args).fetchone()[0]
		for name, node in self.overviews.items():
			with self.subTest(runtime=name):
				namespace = {'sqlite3':sqlite3, 'DB':self.database, **test_tariff_policy('model'), 'budget_settings':lambda db:settings,
							 'periods':lambda:(now,day,month), 'LOCAL_TZ':datetime.timezone.utc, 'datetime':datetime,
							 'calendar':calendar, 'time':time, 'MODEL':'model', 'cost_sum':cost_sum}
				exec(compile(ast.Module(body=[node],type_ignores=[]),'<overview>','exec'),namespace)
				result = namespace['cost_overview']()
				self.assertEqual(result['daily'], 10.0)
				self.assertEqual(result['monthly'], 10.0)
				self.assertEqual(result['reserved'], 9.0)
				self.assertEqual(result['measured'], 1.0)
				self.assertEqual(result['remaining'], 10.0)
				self.assertEqual(result['carried_reservations'], {'daily':5.0, 'monthly':2.0})
				self.assertEqual(result['total'], 18.0)
				self.assertEqual(result['unresolved_reservations']['count'], 3)
				self.assertFalse(result['unresolved_reservations']['truncated'])
				self.assertEqual([row['id'] for row in result['unresolved_reservations']['items']], ['old','earlier','today'])
				self.assertEqual(set(result['unresolved_reservations']['items'][0]), {'id','created','model','kind','usd','dispatch_state'})
				self.assertTrue(all(row['dispatch_state'] is None for row in result['unresolved_reservations']['items']))
				with closing(sqlite3.connect(self.database)) as db, db:
					db.executemany('INSERT INTO ai_cost VALUES (?,?,?,?,?,?,?,?,?,?)',
						[('extra-%02d'%i,month+i,'session','chat','model',0,0,0,1.0,'reserved') for i in range(55)])
				inventory = namespace['cost_overview']()['unresolved_reservations']
				self.assertEqual(inventory['count'], 58)
				self.assertTrue(inventory['truncated'])
				self.assertEqual(len(inventory['items']), 50)
				self.assertEqual(inventory['items'][0]['id'], 'old')
				with closing(sqlite3.connect(self.database)) as db, db:
					self.assertEqual(db.execute("SELECT count(*) FROM ai_cost WHERE state='reserved'").fetchone()[0], 58)
					db.execute("DELETE FROM ai_cost WHERE id LIKE 'extra-%'")

	def test_overview_exposes_recorded_dispatch_without_backfilling_legacy(self):
		now=datetime.datetime.now(datetime.timezone.utc)
		with closing(sqlite3.connect(self.database)) as db,db:
			db.execute('CREATE TABLE ai_cost_meta (id INTEGER PRIMARY KEY, started REAL)')
			db.execute('INSERT INTO ai_cost_meta VALUES (1,?)',(now.timestamp(),))
		settings={'monthly':20.0,'prior_today_usd':0.0,'prior_month_usd':0.0}
		def cost_sum(db,where='',args=()):
			return db.execute('SELECT COALESCE(SUM(usd),0) FROM ai_cost '+where,args).fetchone()[0]
		for name,node in self.overviews.items():
			with self.subTest(runtime=name):
				reserve=self.reserve_function(name)
				first=reserve({'model':'model','max_output_tokens':100},'first',True,operation_id='resolver:'+'a'*64)
				second=reserve({'model':'model','max_output_tokens':100},'second',True,operation_id='resolver:'+'b'*64)
				legacy=reserve({'model':'model','max_output_tokens':100},'legacy',True)
				env={'sqlite3':sqlite3,'DB':self.database,**test_tariff_policy('model'),'json':json,'math':math}
				exec(compile(ast.Module(body=[self.transitions[name]],type_ignores=[]),'<transition>','exec'),env)
				env['transition_cost_dispatch'](first,'not_dispatched')
				env['transition_cost_dispatch'](second,'started')
				env.update(test_tariff_policy('model'),budget_settings=lambda db:settings,periods=lambda:(now,0,0),LOCAL_TZ=datetime.timezone.utc,
					datetime=datetime,calendar=calendar,time=time,MODEL='model',cost_sum=cost_sum)
				exec(compile(ast.Module(body=[node],type_ignores=[]),'<overview>','exec'),env)
				items=env['cost_overview']()['unresolved_reservations']['items']
				self.assertEqual({row['id']:row['dispatch_state'] for row in items},{first:'not_dispatched',second:'started',legacy:None})
				with closing(sqlite3.connect(self.database)) as db,db:
					db.execute('DELETE FROM ai_cost')
					db.execute('DELETE FROM usage')

	def test_write_failure_rolls_back_and_closes_connection(self):
		with closing(sqlite3.connect(self.database)) as db, db:
			db.execute("CREATE TRIGGER reject_usage BEFORE INSERT ON usage BEGIN SELECT RAISE(ABORT, 'injected'); END")
		for name in self.nodes:
			with self.subTest(runtime=name):
				reserve = self.reserve_function(name)
				connect = sqlite3.connect
				connections = []
				def track(*args, **kwargs):
					connection = connect(*args, **kwargs)
					connections.append(connection)
					return connection
				with patch.object(sqlite3, 'connect', side_effect=track):
					with self.assertRaisesRegex(sqlite3.IntegrityError, 'injected'):
						reserve({'model':'model', 'max_output_tokens':100}, name, True)
				self.assertEqual(len(connections), 1)
				with self.assertRaises(sqlite3.ProgrammingError):
					connections[0].execute('SELECT 1')
				with closing(sqlite3.connect(self.database)) as db:
					self.assertEqual(db.execute('SELECT COUNT(*) FROM ai_cost').fetchone()[0], 0)
					self.assertEqual(db.execute('SELECT COUNT(*) FROM usage').fetchone()[0], 0)


if __name__ == '__main__':
	unittest.main()
