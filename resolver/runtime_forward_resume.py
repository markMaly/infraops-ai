"""Forward-dispatch crash-window resume (package surface; runtime embeds twin)."""
from __future__ import annotations

def resume_completed_forward_dispatch(db,ident,generation,operation):
	"""AUD-027 / REM-002: resume verifying after forward terminal commit.

	Covers the crash window where finalization (or degraded state) is durable but
	resolver_cases.operation is still NULL because the lifecycle move never ran.
	"""
	tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
	if 'recovery_sequences' not in tables:
		return False
	sequence=None
	# Bound operation after successful lifecycle move.
	if operation and 'forward_finalizations' in tables:
		row=db.execute(
			"""SELECT f.sequence_id FROM forward_finalizations f
			   JOIN recovery_sequences s ON s.id=f.sequence_id AND s.contract=f.contract
			   WHERE f.sequence_id=? AND f.incident=? AND f.generation=? AND s.state='completed' LIMIT 1""",
			(operation,ident,generation),
		).fetchone()
		if row:
			sequence=row[0]
	# Crash window: finalization committed, operation still NULL.
	if sequence is None and 'forward_finalizations' in tables and 'forward_sequence_bindings' in tables:
		row=db.execute(
			"""SELECT f.sequence_id FROM forward_finalizations f
			   JOIN recovery_sequences s ON s.id=f.sequence_id AND s.contract=f.contract
			   JOIN forward_sequence_bindings b ON b.sequence_id=f.sequence_id
			   WHERE b.incident=? AND b.generation=? AND f.incident=? AND f.generation=?
			     AND s.state='completed' AND (? IS NULL OR f.sequence_id=?) LIMIT 1""",
			(ident,generation,ident,generation,operation,operation),
		).fetchone()
		if row:
			sequence=row[0]
	# Degraded observational terminal has no finalization row.
	if sequence is None and 'forward_sequence_bindings' in tables:
		row=db.execute(
			"""SELECT s.id FROM recovery_sequences s
			   JOIN forward_sequence_bindings b ON b.sequence_id=s.id
			   WHERE b.incident=? AND b.generation=? AND s.state='degraded'
			     AND (? IS NULL OR s.id=?) LIMIT 1""",
			(ident,generation,operation,operation),
		).fetchone()
		if row:
			sequence=row[0]
	# RES-001: terminal_review crash window — physical done, finalize not committed.
	# Hold dispatching so the next tick can finalize; never escalate.
	if sequence is None and 'forward_sequence_bindings' in tables:
		row=db.execute(
			"""SELECT s.id FROM recovery_sequences s
			   JOIN forward_sequence_bindings b ON b.sequence_id=s.id
			   WHERE b.incident=? AND b.generation=? AND s.state='terminal_review'
			     AND (? IS NULL OR s.id=?) LIMIT 1""",
			(ident,generation,operation,operation),
		).fetchone()
		if row:
			# Keep operation NULL so resolver_forward_tick remains eligible to finalize.
			return db.execute(
				"""UPDATE resolver_cases SET next_at=?,detail=?
				   WHERE id=? AND generation=? AND phase='dispatching'""",
				(time.time(),'Resume forward finalize after terminal_review interrupt.',ident,generation),
			).rowcount==1
	if not sequence:
		return False
	# Dispatch crash window: advance into verifying.
	if db.execute(
		"""UPDATE resolver_cases SET phase='verifying',detail=?,next_at=?,operation=COALESCE(operation,?)
		   WHERE id=? AND generation=? AND phase='dispatching'""",
		('Interrupted after forward terminal commit; resume verification.',time.time(),sequence,ident,generation),
	).rowcount==1:
		return True
	# NEW-001: already in forward terminal phases — hold for terminal tick; never escalate.
	return db.execute(
		"""UPDATE resolver_cases SET next_at=?,detail=?,operation=COALESCE(operation,?)
		   WHERE id=? AND generation=? AND phase IN ('verifying','verification_review','review_running')
		     AND (operation IS NULL OR operation=?)""",
		(time.time(),'Resume forward terminal after interrupt.',sequence,ident,generation,sequence),
	).rowcount==1


