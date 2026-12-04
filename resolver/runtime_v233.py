"""
Retired V2.33 compatibility runtime. Ingestion and historical reads only.
Autonomous recovery requires the supported runtime.py implementation.
"""

import json
import time
import math
import uuid
import hashlib
import sqlite3
from pathlib import Path
from typing import Dict

# Import new V2.33 kernel modules (these are embedded alongside runtime by the upgrade script)
# from resolver.v233_kernel import decision_artifact, compute_confidence, registry, selector, autonomy_gate
# from resolver.runbook_adapters import registry as runbook_registry, VerificationAdapter
# from resolver.knowledge_bridge import bridge, EventType, record_successful_repair, observe_user_approval, observe_user_rejection, get_recommendations

# For now, assume they're injected by the upgrade script. We'll use local imports/fallbacks.

RESOLVER_MODELS = ('gpt-4.1-mini', 'gpt-5.4-mini')
RESOLVER_DEFAULTS = {
	'analysis_model': 'gpt-5.4-mini',
	'resolution_model': 'gpt-5.4-mini',
	'verification_model': 'gpt-4.1-mini',
	'max_attempts': 3,
	'retry_seconds': 3600,
	'verify_seconds': 180,
	'deadline_seconds': 14400,
	'alloy_start_auto_enabled': True,
	'alloy_start_confidence_threshold': 0.7
}

class ResolverConnection(sqlite3.Connection):
	def __exit__(self, *args):
		try:
			return super().__exit__(*args)
		finally:
			self.close()

class ResolverDatabase:
	def connect(self, path):
		return sqlite3.connect(path, factory=ResolverConnection)

resolver_database = ResolverDatabase()

def resolver_init():
	"""Initialize resolver tables, including new V2.33 multi-strategy schema."""
	with resolver_database.connect(DB) as db:
		db.execute('CREATE TABLE IF NOT EXISTS resolver_settings (id INTEGER PRIMARY KEY, data TEXT NOT NULL)')
		# V2.32 resolver_cases schema
		db.execute('''CREATE TABLE IF NOT EXISTS resolver_cases (
			id TEXT PRIMARY KEY,
			fingerprint TEXT NOT NULL,
			phase TEXT NOT NULL,
			generation INTEGER NOT NULL,
			attempts INTEGER NOT NULL,
			operation TEXT,
			next_at REAL NOT NULL,
			started REAL NOT NULL,
			attempt_at REAL,
			grafana TEXT NOT NULL,
			last_received REAL NOT NULL,
			detail TEXT NOT NULL
		)''')

		# V2.33 strategy tracking (extends resolver_cases)
		db.execute('''CREATE TABLE IF NOT EXISTS resolver_strategies (
			repair_id TEXT PRIMARY KEY,
			incident_id TEXT NOT NULL,
			generation INTEGER NOT NULL,
			strategy_index INTEGER NOT NULL,
			runbook TEXT NOT NULL,
			started REAL NOT NULL,
			completed REAL,
			status TEXT NOT NULL,
			confidence REAL,
			evidence TEXT,
			FOREIGN KEY(incident_id) REFERENCES resolver_cases(id)
		)''')

		db.execute('CREATE TABLE IF NOT EXISTS resolver_journal (seq INTEGER PRIMARY KEY, incident TEXT NOT NULL, ts REAL NOT NULL, phase TEXT NOT NULL, data TEXT NOT NULL)')
		# V2.32 resolver_memory schema
		db.execute('''CREATE TABLE IF NOT EXISTS resolver_memory (
			id TEXT PRIMARY KEY,
			incident TEXT NOT NULL,
			fingerprint TEXT NOT NULL,
			runbook TEXT NOT NULL,
			evidence TEXT NOT NULL,
			created REAL NOT NULL
		)''')

		# V2.33 knowledge bridge table (extends resolver_memory)
		db.execute('''CREATE TABLE IF NOT EXISTS resolver_knowledge (
			repair_id TEXT PRIMARY KEY,
			incident_fingerprint TEXT NOT NULL,
			runbook TEXT NOT NULL,
			strategy_index INTEGER NOT NULL,
			resolver_confidence REAL NOT NULL,
			resolver_timestamp REAL NOT NULL,
			resolver_evidence TEXT NOT NULL,
			chat_feedback TEXT,
			chat_timestamp REAL,
			chat_session TEXT,
			chat_note TEXT,
			created_at REAL NOT NULL,
			ttl_seconds INTEGER NOT NULL
		)''')

		# Escalate interrupted phases after crash
		db.execute("""UPDATE resolver_cases SET phase='escalated',detail='Interrupted stage; inspect journal and executor audit before retrying.' 
					  WHERE phase IN ('analysis_running','planning_running','review_running','dispatching')""")

def resolver_settings():
	"""Get current resolver settings (with V2.33 autonomy config)."""
	with resolver_database.connect(DB) as db:
		row = db.execute('SELECT data FROM resolver_settings WHERE id=1').fetchone()
	return {**RESOLVER_DEFAULTS, **(json.loads(row[0]) if row else {})}

def resolver_config(body=None):
	"""Validate and save resolver settings."""
	if body is not None:
		if not isinstance(body, dict) or set(body) != set(RESOLVER_DEFAULTS):
			raise ValueError('Invalid resolver settings fields')
		for name in ('analysis_model', 'resolution_model', 'verification_model'):
			if body[name] not in RESOLVER_MODELS:
				raise ValueError('Model has no supported tariff/capability profile')
		for name, low, high in [
			('max_attempts', 1, 10),
			('retry_seconds', 3600, 86400),
			('verify_seconds', 30, 900),
			('deadline_seconds', 3600, 604800),
			('alloy_start_confidence_threshold', 0.0, 1.0)
		]:
			if name in body:
				val = body.get(name)
				if name == 'alloy_start_confidence_threshold':
					if type(val) not in (int, float) or not math.isfinite(val) or not 0.0 <= val <= 1.0:
						raise ValueError(f'Invalid {name}')
				else:
					if type(val) is not int or not low <= val <= high:
						raise ValueError(f'Invalid {name}')
		if type(body['alloy_start_auto_enabled']) is not bool:
			raise ValueError('Invalid autonomy setting')
		with resolver_database.connect(DB) as db:
			db.execute('INSERT OR REPLACE INTO resolver_settings VALUES (1,?)', (json.dumps(body),))
	return {
		'settings': resolver_settings(),
		'models': list(RESOLVER_MODELS),
		'runbooks': ['alloy_start'],
		'note': 'V2.33 retired: ingestion only; autonomous recovery requires upgrade.'
	}

def resolver_log(db, ident, phase, data):
	"""Log phase transition to journal."""
	db.execute('INSERT INTO resolver_journal (incident,ts,phase,data) VALUES (?,?,?,?)',
			   (ident, time.time(), phase, json.dumps(data, ensure_ascii=True)))

def resolver_move(ident, generation, phase, detail, **values):
	"""Atomically transition resolver case to new phase."""
	allowed = {'operation', 'attempts', 'attempt_at', 'next_at'}
	if set(values) - allowed:
		raise ValueError('Invalid transition field')
	with resolver_database.connect(DB) as db:
		db.execute('BEGIN IMMEDIATE')
		changed = db.execute(
			'UPDATE resolver_cases SET phase=?,detail=?' + ''.join(','+key+'=?' for key in values) + ' WHERE id=? AND generation=?',
			(phase, str(detail)[:1000], *values.values(), ident, generation)
		).rowcount
		if changed:
			resolver_log(db, ident, phase, {'detail': str(detail)[:1000], **values})
			state = 'resolved' if phase == 'resolved' else 'analysis_incomplete' if phase == 'escalated' else phase
			db.execute('UPDATE incidents SET state=?,updated=? WHERE id=?', (state, time.time(), ident))
	return bool(changed)

def resolver_ingest():
	"""Ingest Grafana events and initialize resolver cases. Enhanced error reporting."""
	for path in sorted(INBOX.glob('*.json'))[:50]:
		try:
			rows = json.loads(path.read_text(encoding='utf-8'))
			if not isinstance(rows, list):
				raise ValueError(f'Expected normalized event list, got {type(rows).__name__}')
			with resolver_database.connect(DB) as db:
				db.execute('BEGIN IMMEDIATE')
				for event_idx, event in enumerate(rows):
					try:
						if not isinstance(event, dict) or event.get('status') not in ('firing', 'resolved'):
							raise ValueError(f'Event {event_idx}: invalid status or not a dict')
						ident, fingerprint = event['id'], event['fingerprint']
						received = event['received']
						if not isinstance(ident, str) or not ident or not isinstance(fingerprint, str) or not fingerprint or not isinstance(event['labels'], dict):
							raise ValueError(f'Event {event_idx}: invalid or missing id/fingerprint/labels')
						if type(received) not in (int, float) or not math.isfinite(received) or received > time.time() + 300:
							raise ValueError(f'Event {event_idx}: invalid timestamp {received}')

						alias = db.execute('SELECT incident_id FROM incident_aliases WHERE event_id=?', (ident,)).fetchone()
						row = db.execute('SELECT id,phase,generation,last_received,grafana FROM resolver_cases WHERE id=?', (alias[0] if alias else ident,)).fetchone()
						if row is None:
							row = db.execute('SELECT id,phase,generation,last_received,grafana FROM resolver_cases WHERE fingerprint=? ORDER BY last_received DESC LIMIT 1', (fingerprint,)).fetchone()
						if row:
							stored = db.execute('SELECT fingerprint FROM resolver_cases WHERE id=?', (row[0],)).fetchone()
							if stored[0] != fingerprint:
								raise ValueError(f'Event {event_idx}: fingerprint conflict for {row[0]}')
							db.execute('INSERT OR IGNORE INTO incident_aliases VALUES (?,?)', (ident, row[0]))
							ident = row[0]
							if received <= row[3]:
								continue
							if event['status'] == 'firing' and row[4] == 'firing':
								db.execute('UPDATE resolver_cases SET last_received=? WHERE id=?', (received, ident))
								continue
							generation = row[2] + 1
						else:
							generation = 1

						now = time.time()
						phase = 'diagnosing' if event['status'] == 'firing' else ('verifying' if row and row[1] not in ('resolved', 'escalated') else 'observing')

						if row and event['status'] == 'resolved':
							db.execute('UPDATE resolver_cases SET grafana=?,last_received=? WHERE id=?', ('resolved', received, ident))
							resolver_log(db, ident, 'grafana_resolved', {'received': received})
							continue

						if row:
							resolver_log(db, ident, 'previous_episode', {'generation': row[2], 'phase': row[1]})

						db.execute('INSERT OR REPLACE INTO resolver_cases (id,fingerprint,phase,generation,attempts,operation,next_at,started,attempt_at,grafana,last_received,detail) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
								   (ident, fingerprint, phase, generation, 0, None, now, now, None, event['status'], received, 'Webhook received'))
						db.execute('INSERT OR REPLACE INTO incidents VALUES (?,?,?,?,?,?,?,?)',
								   (ident, json.dumps(event), 'queued' if phase == 'diagnosing' else 'monitoring', received, now, str(uuid.uuid4()), '', ''))
						resolver_log(db, ident, phase, {'received': received, 'generation': generation})
					except Exception as e:
						raise ValueError(f'Event {event_idx} processing failed: {str(e)}')
			path.unlink()
		except sqlite3.OperationalError as e:
			# DB locked or other transient error; skip and try next batch
			continue
		except Exception as e:
			# Parse error or validation error; mark as bad file for manual review
			path.rename(path.with_suffix('.bad'))

def _ingest():
	return resolver_ingest()

def resolver_case(ident):
	"""Fetch resolver case details."""
	with resolver_database.connect(DB) as db:
		db.row_factory = sqlite3.Row
		row = db.execute('SELECT * FROM resolver_cases WHERE id=?', (ident,)).fetchone()
	return dict(row) if row else None

def resolver_ai(case, stage, prompt, session):
	"""Invoke AI analysis/planning/verification via chat (read-only in incident mode)."""
	return chat(prompt, session, incident=True, resolver_stage=stage)

def resolver_record_strategy_started(incident_id: str, generation: int, strategy_index: int, runbook: str):
	"""Record the start of strategy execution."""
	repair_id = hashlib.sha256((incident_id + ':v233:' + str(generation) + ':' + str(strategy_index)).encode()).hexdigest()
	with resolver_database.connect(DB) as db:
		db.execute('''INSERT OR REPLACE INTO resolver_strategies 
					  (repair_id, incident_id, generation, strategy_index, runbook, started, status)
					  VALUES (?, ?, ?, ?, ?, ?, ?)''',
				   (repair_id, incident_id, generation, strategy_index, runbook, time.time(), 'running'))
	return repair_id

def resolver_record_strategy_outcome(repair_id: str, status: str, confidence: float = 0.0, evidence: Dict = None):
	"""Record outcome of strategy execution."""
	with resolver_database.connect(DB) as db:
		db.execute('''UPDATE resolver_strategies 
					  SET status=?, completed=?, confidence=?, evidence=?
					  WHERE repair_id=?''',
				   (status, time.time(), confidence, json.dumps(evidence or {}) if evidence else None, repair_id))

def resolver_tick():
	"""Retired compatibility runtime. Never dispatch writes or replay repairs.

	The supported runtime.py owns durable reservations, stop enforcement,
	and independent application verification. Legacy deployments must upgrade
	before resuming autonomous recovery.
	"""
	with resolver_database.connect(DB) as db:
		db.row_factory = sqlite3.Row
		row = db.execute("""SELECT id,generation FROM resolver_cases
			WHERE phase NOT IN ('resolved','escalated','observing')
			AND next_at<=? ORDER BY next_at LIMIT 1""",(time.time(),)).fetchone()
	if row is not None:
		resolver_move(row['id'],row['generation'],'escalated',
			'Legacy V2.33 runtime retired; upgrade required before autonomous recovery.')


def incidents_list():
	"""Read incidents and journal within a single live connection."""
	with resolver_database.connect(DB) as db:
		db.row_factory = sqlite3.Row
		rows = db.execute('SELECT * FROM incidents ORDER BY updated DESC').fetchall()
		result = []
		for row in rows:
			record = dict(row)
			case = db.execute('SELECT * FROM resolver_cases WHERE id=?',(row['id'],)).fetchone()
			if case:
				record['resolver_case'] = dict(case)
				journal = db.execute('SELECT * FROM resolver_journal WHERE incident=? ORDER BY seq DESC LIMIT 10',(row['id'],)).fetchall()
				record['resolver_journal'] = [dict(j) for j in journal]
			result.append(record)
		return result

def healing_worker():
	"""V2.32 ingestion-only worker (no repair dispatch)."""
	resolver_ingest()
