"""Atomic and idempotent settlement of the existing ai_cost ledger."""
import ast
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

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


if __name__ == '__main__':
	unittest.main()
