"""Atomic and idempotent settlement of the existing ai_cost ledger."""
import ast
import json
import math
import sqlite3
import tempfile
import threading
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


class AiCostSettlementTests(unittest.TestCase):
	@classmethod
	def setUpClass(cls):
		from scripts.release_agent_artifact import generate_release_agent_v238

		sources = {
			'source': (ROOT / 'source' / 'app.py').read_text(encoding='utf-8'),
			'generated': generate_release_agent_v238()['agent'],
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
			db.execute('CREATE TABLE ai_cost (id TEXT PRIMARY KEY, model TEXT, input INTEGER, cached INTEGER, output INTEGER, usd REAL, state TEXT)')

	def insert_reservation(self, ident):
		with closing(sqlite3.connect(self.database)) as db, db:
			db.execute('INSERT INTO ai_cost VALUES (?,?,0,0,0,?,?)', (ident, 'model', 0.5, 'reserved'))

	def settle_function(self, name):
		namespace = {'sqlite3': sqlite3, 'DB': self.database, 'RATES': {'model': (1, 0.1, 2)}}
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

	def test_unknown_tariff_and_unexpected_state_preserve_reservation(self):
		for name in self.nodes:
			with self.subTest(runtime=name):
				ident = 'invalid-' + name
				self.insert_reservation(ident)
				settle = self.settle_function(name)
				usage = {'usage': {'input_tokens': 2, 'output_tokens': 3}}
				with closing(sqlite3.connect(self.database)) as db, db:
					db.execute('UPDATE ai_cost SET model=? WHERE id=?', ('unknown', ident))
				with self.assertRaisesRegex(ValueError, 'cost_tariff_unavailable'):
					settle(ident, usage)
				self.assertEqual(self.row(ident), (0, 0, 0, 0.5, 'reserved'))
				with closing(sqlite3.connect(self.database)) as db, db:
					db.execute('UPDATE ai_cost SET state=? WHERE id=?', ('unexpected', ident))
				for response in ({}, usage):
					with self.assertRaisesRegex(ValueError, 'invalid_cost_reservation_state'):
						settle(ident, response)
				self.assertEqual(self.row(ident), (0, 0, 0, 0.5, 'unexpected'))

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
		for name, source in sources.items():
			tree = ast.parse(source)
			cls.nodes[name] = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'reserve_cost'][-1]

	def setUp(self):
		temp = tempfile.TemporaryDirectory()
		self.addCleanup(temp.cleanup)
		self.database = str(Path(temp.name) / 'cost.sqlite')
		with closing(sqlite3.connect(self.database)) as db, db:
			db.execute('CREATE TABLE ai_cost (id TEXT PRIMARY KEY, ts REAL, session TEXT, kind TEXT, model TEXT, input INTEGER, cached INTEGER, output INTEGER, usd REAL, state TEXT)')
			db.execute('CREATE TABLE usage (ts REAL)')
			db.execute('CREATE TABLE incidents (session TEXT)')

	def reserve_function(self, name, limit=1.0):
		settings = {'calls': 500, 'daily': limit, 'monthly': limit, 'incident': limit, 'prior_today_usd': 0, 'prior_month_usd': 0}
		def cost_sum(db, where='', args=()):
			return db.execute('SELECT COALESCE(SUM(usd),0) FROM ai_cost ' + where, args).fetchone()[0]
		namespace = {'sqlite3':sqlite3, 'DB':self.database, 'RATES':{'model':(1,0.1,2)},
					 'json':json, 'math':math, 'uuid':uuid, 'time':time,
					 'periods':lambda: (None, 0, 0), 'budget_settings':lambda db:settings, 'cost_sum':cost_sum}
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
