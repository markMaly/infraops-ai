"""
V2.33 Knowledge Bridge: Bidirectional learning and shared memory between chat and resolver.
Tracks provenance, confidence, TTL and contradiction detection.
"""

import json
import time
import hashlib
import math
import copy
from typing import Dict, Any, List, Optional, Tuple
from enum import Enum

class EventType(Enum):
	"""Knowledge event types."""
	RESOLVER_LEARNED_SUCCESSFUL_REPAIR = "resolver_learned_successful_repair"
	CHAT_OBSERVED_USER_APPROVAL = "chat_observed_user_approval"
	CHAT_OBSERVED_USER_REJECTION = "chat_observed_user_rejection"
	CHAT_LEARNED_PREVENTIVE_TIP = "chat_learned_preventive_tip"
	CHAT_OBSERVED_MANUAL_RESOLUTION = "chat_observed_manual_resolution"

class MemoryEntry:
	"""
	Single entry in bidirectional knowledge bridge.
	Combines verified repair (from resolver) with optional chat feedback (from user).
	"""
	def __init__(self, repair_id: str, incident_fingerprint: str, runbook: str, strategy_index: int = 1):
		if not repair_id or not isinstance(repair_id, str):
			raise ValueError(f"repair_id must be non-empty string, got {repair_id}")
		if not incident_fingerprint or not isinstance(incident_fingerprint, str):
			raise ValueError(f"incident_fingerprint must be non-empty string, got {incident_fingerprint}")
		if not runbook or not isinstance(runbook, str):
			raise ValueError(f"runbook must be non-empty string, got {runbook}")
		if type(strategy_index) is not int or not 1 <= strategy_index <= 3:
			raise ValueError(f"strategy_index must be 1-3, got {strategy_index}")

		self.repair_id = repair_id[:256]  # Truncate to prevent DB issues
		self.incident_fingerprint = incident_fingerprint[:256]
		self.runbook = runbook[:128]
		self.strategy_index = int(strategy_index)
		self.resolver_confidence: float = 0.0
		self.resolver_timestamp: float = time.time()
		self.resolver_evidence: Dict[str, Any] = {}
		self.resolver_serial: int = 0

		self.chat_feedback: Optional[str] = None
		self.chat_timestamp: Optional[float] = None
		self.chat_session: Optional[str] = None
		self.chat_note: Optional[str] = None

		self.created_at: float = time.time()
		self.ttl_seconds: int = 14 * 86400
		self.confidence_now: float = 0.0

	def mark_approved_by_chat(self, session: str, note: str = ""):
		"""Record that user approved this repair in chat."""
		self.chat_feedback = 'approved'
		self.chat_session = session
		self.chat_timestamp = time.time()
		self.chat_note = note

	def mark_rejected_by_chat(self, session: str, reason: str = ""):
		"""Record that user rejected this repair in chat."""
		self.chat_feedback = 'rejected'
		self.chat_session = session
		self.chat_timestamp = time.time()
		self.chat_note = reason

	def is_expired(self, now: Optional[float] = None) -> bool:
		"""Check if entry has exceeded TTL."""
		if now is None:
			now = time.time()
		return (now - self.created_at) >= self.ttl_seconds

	def update_confidence_decayed(self, now: Optional[float] = None) -> float:
		"""
		Compute current confidence with time decay.
		Decay formula: conf_now = resolver_confidence * (1 - (age / ttl)^2)
		After 50% TTL, confidence is 75% of original. After 100% TTL, confidence becomes 0.
		"""
		if now is None:
			now = time.time()

		age = now - self.created_at
		if age <= 0:
			self.confidence_now = self.resolver_confidence
		elif age >= self.ttl_seconds:
			self.confidence_now = 0.0
		else:
			fraction = age / self.ttl_seconds
			decay = 1.0 - (fraction ** 2)  # Quadratic decay
			self.confidence_now = self.resolver_confidence * decay
		return self.confidence_now

	def to_dict(self) -> Dict[str, Any]:
		return {
			'repair_id': self.repair_id,
			'incident_fingerprint': self.incident_fingerprint,
			'runbook': self.runbook,
			'strategy_index': self.strategy_index,
			'resolver_confidence': self.resolver_confidence,
			'resolver_serial': self.resolver_serial,
			'resolver_timestamp': self.resolver_timestamp,
			'resolver_evidence': copy.deepcopy(self.resolver_evidence),
			'chat_feedback': self.chat_feedback,
			'chat_timestamp': self.chat_timestamp,
			'chat_session': self.chat_session,
			'chat_note': self.chat_note,
			'created_at': self.created_at,
			'age_seconds': time.time() - self.created_at,
			'ttl_seconds': self.ttl_seconds,
			'confidence_now': round(self.update_confidence_decayed(), 3)
		}

class RecommendationSet:
	"""
	For a given incident fingerprint, ranked repairs with confidence and chat feedback.
	Used by resolver to find similar past incidents.
	"""
	def __init__(self, incident_fingerprint: str):
		self.incident_fingerprint = incident_fingerprint
		self.entries: List[MemoryEntry] = []

	def add_entry(self, entry: MemoryEntry):
		"""Add a historical repair entry."""
		self.entries.append(entry)

	def get_top_recommendations(self, now: Optional[float] = None, max_count: int = 3) -> List[Tuple[MemoryEntry, float, str]]:
		"""
		Return ranked recommendations: (entry, confidence, reason).
		Ranking: approved by chat > high resolver confidence > recent > not expired
		Sorted by confidence descending.
		"""
		if now is None:
			now = time.time()

		scored = []
		for entry in self.entries:
			if entry.is_expired(now) or entry.chat_feedback == 'rejected':
				continue  # Expired entries not recommended

			# Base confidence
			conf = entry.update_confidence_decayed(now)

			# Boost if approved by chat
			if entry.chat_feedback == 'approved':
				conf = min(1.0, conf + 0.2)
				reason = "Approved by operator (advisory only)"
			else:
				reason = f"Resolver confidence {round(entry.resolver_confidence, 2)}"

			# Penalty if rejected
			if entry.chat_feedback == 'rejected':
				conf = max(0.0, conf - 0.3)
				reason = f"Rejected by user: {entry.chat_note}"

			scored.append((entry, conf, reason))

		# Sort by confidence descending
		scored.sort(key=lambda x: x[1], reverse=True)
		return scored[:max_count]

class KnowledgeBridge:
	"""
	Central bidirectional learning store and event handler.
	Manages repairs, user feedback, recommendations and TTL decay.
	PERFORMANCE: Includes batch query support and frequency cache.
	"""
	def __init__(self):
		self.memory: Dict[str, MemoryEntry] = {}          # repair_id -> MemoryEntry
		self.fingerprint_index: Dict[str, List[str]] = {} # incident_fingerprint -> [repair_id, ...]
		self.events: List[Dict[str, Any]] = []            # Audit log of knowledge events
		self.query_cache: Dict[str, Tuple[Any, float]] = {}  # PERFORMANCE: Cache frequent queries (60s TTL)

	def record_resolver_repair(self, repair_id: str, incident_fingerprint: str, runbook: str, strategy_index: int,
							   confidence: float, evidence: Dict[str, Any], serial: int = 0) -> MemoryEntry:
		"""
		Record a successful repair verified by resolver.
		Called after independent health verification confirms repair worked.
		"""
		if type(confidence) not in (int,float) or not math.isfinite(confidence) or not 0<=confidence<=1 or not isinstance(evidence,dict):
			raise ValueError("Invalid repair evidence")
		if not all(isinstance(v,str) and 0<len(v)<=limit for v,limit in ((repair_id,256),(incident_fingerprint,256),(runbook,128))):
			raise ValueError("Invalid repair identity")
		if repair_id in self.memory:
			entry=self.memory[repair_id]
			if (entry.incident_fingerprint,entry.runbook,entry.strategy_index,entry.resolver_confidence,entry.resolver_evidence)!=(incident_fingerprint,runbook,strategy_index,confidence,evidence):
				raise ValueError("Conflicting repair identity")
			return entry
		entry = MemoryEntry(repair_id, incident_fingerprint, runbook, strategy_index)
		entry.resolver_confidence = confidence
		entry.resolver_evidence = copy.deepcopy(evidence)
		entry.resolver_serial = serial

		self.memory[repair_id] = entry
		self._invalidate_cache_for_fingerprint(incident_fingerprint)
		if incident_fingerprint not in self.fingerprint_index:
			self.fingerprint_index[incident_fingerprint] = []
		self.fingerprint_index[incident_fingerprint].append(repair_id)

		self.events.append({
			'event_type': EventType.RESOLVER_LEARNED_SUCCESSFUL_REPAIR.value,
			'timestamp': time.time(),
			'repair_id': repair_id,
			'incident_fingerprint': incident_fingerprint,
			'runbook': runbook,
			'strategy_index': strategy_index,
			'confidence': confidence
		})

		return entry

	def observe_chat_approval(self, repair_id: str, chat_session: str, note: str = ""):
		"""
		Called when user approves a repair via chat (e.g., "Yes, go ahead").
		Boosts confidence for future similar incidents.
		"""
		entry = self.memory.get(repair_id)
		if not entry:
			return  # Entry not found; ignore

		entry.mark_approved_by_chat(chat_session, note)
		self._invalidate_cache_for_fingerprint(entry.incident_fingerprint)

		self.events.append({
			'event_type': EventType.CHAT_OBSERVED_USER_APPROVAL.value,
			'timestamp': time.time(),
			'repair_id': repair_id,
			'chat_session': chat_session,
			'note': note
		})

	def observe_chat_rejection(self, repair_id: str, chat_session: str, reason: str = ""):
		"""
		Called when user rejects a repair via chat (e.g., "No, don't do this").
		Lowers confidence for future similar incidents.
		"""
		entry = self.memory.get(repair_id)
		if not entry:
			return  # Entry not found; ignore

		entry.mark_rejected_by_chat(chat_session, reason)
		self._invalidate_cache_for_fingerprint(entry.incident_fingerprint)

		self.events.append({
			'event_type': EventType.CHAT_OBSERVED_USER_REJECTION.value,
			'timestamp': time.time(),
			'repair_id': repair_id,
			'chat_session': chat_session,
			'reason': reason
		})

	def get_recommendations_for_fingerprint(self, incident_fingerprint: str, now: Optional[float] = None, max_count: int = 3) -> List[Tuple[MemoryEntry, float, str]]:
		"""
		Get top recommendations for an incident fingerprint.
		Used by resolver to find similar past incidents and suggest strategies.
		"""
		repair_ids = self.fingerprint_index.get(incident_fingerprint, [])
		entries = [self.memory[rid] for rid in repair_ids if rid in self.memory]

		rec_set = RecommendationSet(incident_fingerprint)
		for entry in entries:
			rec_set.add_entry(entry)

		return rec_set.get_top_recommendations(now, max_count=max_count)

	def detect_contradictions_for_fingerprint(self, incident_fingerprint: str) -> Dict[str, Any]:
		"""
		Detect if same fingerprint was resolved by different strategies.
		Returns {strategy_index: count, ...} and warning if conflicts detected.
		"""
		repair_ids = self.fingerprint_index.get(incident_fingerprint, [])
		strategy_counts: Dict[int, int] = {}

		for rid in repair_ids:
			entry = self.memory.get(rid)
			if entry and not entry.is_expired():
				idx = entry.strategy_index
				strategy_counts[idx] = strategy_counts.get(idx, 0) + 1

		conflicts = len([c for c in strategy_counts.values() if c > 0])
		return {
			'strategy_distribution': strategy_counts,
			'conflicting_strategies': conflicts > 1,
			'total_repairs': sum(strategy_counts.values()),
			'unique_strategies_used': conflicts
		}

	def get_strategy_prediction_for_fingerprint(self, incident_fingerprint: str) -> Dict[str, Any]:
		"""Rank repair strategies using decayed confidence and user feedback."""
		cache_key = f"strategy_pred_{incident_fingerprint}"
		cached = self.query_cache.get(cache_key)
		if cached and time.time() - cached[1] < 60:
			return copy.deepcopy(cached[0])
		repair_ids = self.fingerprint_index.get(incident_fingerprint, [])
		strategy_stats: Dict[int, List[float]] = {1: [], 2: [], 3: []}
		now = time.time()
		for rid in repair_ids:
			entry = self.memory.get(rid)
			if entry and not entry.is_expired(now) and entry.chat_feedback!='rejected':
				confidence = entry.update_confidence_decayed(now)
				if entry.chat_feedback == 'approved':
					confidence = min(1.0, confidence + 0.2)
				elif entry.chat_feedback == 'rejected':
					confidence = max(0.0, confidence - 0.3)
				strategy_stats[entry.strategy_index].append(confidence)

		strategy_scores = {
			index: {
				'avg_confidence': sum(values) / len(values),
				'success_count': len(values),
				'approval_rate': sum(value > 0.7 for value in values) / len(values)
			}
			for index, values in strategy_stats.items() if values
		}
		if not strategy_scores:
			result = {
				'best_strategy_index': None,
				'confidence_per_strategy': {1: 0.5, 2: 0.5, 3: 0.5},
				'recommendation': 'No verified history; investigate independently'
			}
		else:
			best_idx = max(strategy_scores, key=lambda index: strategy_scores[index]['avg_confidence'])
			best_score = strategy_scores[best_idx]['avg_confidence']
			if best_score >= 0.85:
				recommendation = f'Strategy {best_idx} highly recommended ({best_score:.1%} confidence)'
			elif best_score >= 0.7:
				recommendation = f'Strategy {best_idx} recommended ({best_score:.1%} confidence)'
			else:
				recommendation = f'Strategy {best_idx} tested but low confidence; consider alternatives'
			result = {
				'best_strategy_index': best_idx,
				'confidence_per_strategy': {
					index: round(strategy_scores[index]['avg_confidence'], 2) if index in strategy_scores else 0.5
					for index in (1, 2, 3)
				},
				'recommendation': recommendation,
				'strategy_stats': strategy_scores
			}
		result['authority']='none'
		self.query_cache[cache_key] = (copy.deepcopy(result), time.time())
		return result
	def batch_get_recommendations(self, fingerprints: List[str], max_count: int = 5) -> Dict[str, List[Tuple[str, float]]]:
		"""
		PERFORMANCE: Batch lookup of recommendations for multiple fingerprints.
		Reduces repeated individual queries. Returns {fingerprint: [(strategy, confidence), ...]}.
		"""
		results = {}
		now = time.time()

		for fp in fingerprints:
			# Check cache first (60s TTL)
			cache_key = ("recs",fp,max_count)
			if cache_key in self.query_cache:
				cached_result, cached_time = self.query_cache[cache_key]
				if now - cached_time < 60:
					results[fp] = cached_result
					continue

			# Fetch fresh
			recs = self.get_recommendations_for_fingerprint(fp, now=now, max_count=max_count)
			results[fp] = recs
			self.query_cache[cache_key] = (recs, now)

		return results

	def batch_get_predictions(self, fingerprints: List[str]) -> Dict[str, Dict[str, Any]]:
		"""
		PERFORMANCE: Batch lookup of strategy predictions for multiple fingerprints.
		Reduces N separate lookups to single pass with cache reuse.
		"""
		results = {}
		now = time.time()

		for fp in fingerprints:
			cache_key = f"strategy_pred_{fp}"
			if cache_key in self.query_cache:
				cached_result, cached_time = self.query_cache[cache_key]
				if now - cached_time < 60:
					results[fp] = cached_result
					continue

			pred = self.get_strategy_prediction_for_fingerprint(fp)
			results[fp] = pred
			self.query_cache[cache_key] = (pred, now)

		return results

	def _invalidate_cache_for_fingerprint(self, fingerprint: str):
		"""Invalidate cached recommendations and predictions for a fingerprint."""
		keys_to_remove = [key for key in self.query_cache if key==f"strategy_pred_{fingerprint}" or (isinstance(key,tuple) and key[1]==fingerprint)]
		for key in keys_to_remove:
			del self.query_cache[key]
	def cleanup_expired(self) -> int:
		"""
		Remove expired entries from memory.
		Returns count of removed entries.
		"""
		now = time.time()
		to_remove = [rid for rid, entry in self.memory.items() if entry.is_expired(now)]

		for rid in to_remove:
			entry = self.memory[rid]
			fingerprint = entry.incident_fingerprint
			if fingerprint in self.fingerprint_index:
				self.fingerprint_index[fingerprint] = [r for r in self.fingerprint_index[fingerprint] if r != rid]
				if not self.fingerprint_index[fingerprint]:
					del self.fingerprint_index[fingerprint]
			del self.memory[rid]
			self._invalidate_cache_for_fingerprint(fingerprint)

		return len(to_remove)

	def get_memory_stats(self) -> Dict[str, Any]:
		"""Get memory usage statistics."""
		now = time.time()
		total = len(self.memory)
		active = sum(1 for entry in self.memory.values() if not entry.is_expired(now))
		approved = sum(1 for entry in self.memory.values() if entry.chat_feedback == 'approved')
		rejected = sum(1 for entry in self.memory.values() if entry.chat_feedback == 'rejected')

		return {
			'total_entries': total,
			'active_entries': active,
			'expired_entries': total - active,
			'approved_by_user': approved,
			'rejected_by_user': rejected,
			'unique_fingerprints': len(self.fingerprint_index),
			'total_events': len(self.events)
		}

	def to_dict(self) -> Dict[str, Any]:
		"""Non-destructive versioned snapshot; derived indices are not authoritative."""
		return {
			'schema': 1,
			'entries': {rid: entry.to_dict() for rid, entry in self.memory.items()},
			'fingerprint_index': copy.deepcopy(self.fingerprint_index),
			'events': copy.deepcopy(self.events),
			'stats': self.get_memory_stats(),
			'cleanup_expired_count': 0
		}

	@staticmethod
	def from_dict(d: Dict[str, Any]) -> 'KnowledgeBridge':
		"""Restore validated records; rebuild indices and never restore cached scores."""
		if not isinstance(d,dict) or d.get('schema',1)!=1 or not isinstance(d.get('entries'),dict) or len(d['entries'])>10000:
			raise ValueError('Invalid knowledge snapshot')
		bridge=KnowledgeBridge()
		for rid,row in d['entries'].items():
			if not isinstance(row,dict) or row.get('repair_id')!=rid:
				raise ValueError('Invalid knowledge entry identity')
			entry=bridge.record_resolver_repair(rid,row['incident_fingerprint'],row['runbook'],row['strategy_index'],row['resolver_confidence'],row['resolver_evidence'],row.get('resolver_serial',0))
			for name in ('created_at','resolver_timestamp'):
				value=row[name]
				if type(value) not in (int,float) or not math.isfinite(value) or value<0:
					raise ValueError('Invalid knowledge timestamp')
				setattr(entry,name,value)
			ttl=row['ttl_seconds']
			if type(ttl) is not int or not 1<=ttl<=365*86400:
				raise ValueError('Invalid knowledge TTL')
			entry.ttl_seconds=ttl
			feedback=row.get('chat_feedback')
			if feedback not in (None,'approved','rejected'):
				raise ValueError('Invalid knowledge feedback')
			stamp=row.get('chat_timestamp')
			if stamp is not None and (type(stamp) not in (int,float) or not math.isfinite(stamp) or stamp<0):
				raise ValueError('Invalid feedback timestamp')
			if feedback is not None and stamp is None:
				raise ValueError('Missing feedback timestamp')
			entry.chat_feedback=feedback
			entry.chat_timestamp=stamp
			for name in ('chat_session','chat_note'):
				value=row.get(name)
				if value is not None and (not isinstance(value,str) or len(value)>16384):
					raise ValueError('Invalid feedback field')
				setattr(entry,name,value)
			entry.update_confidence_decayed()
		events=d.get('events',[])
		if not isinstance(events,list) or len(events)>100000 or any(not isinstance(e,dict) for e in events):
			raise ValueError('Invalid knowledge audit history')
		bridge.events=copy.deepcopy(events)
		return bridge

	def compress_knowledge(self, keep_ratio: float = 0.8) -> Dict[str, Any]:
		if type(keep_ratio) not in (int,float) or not math.isfinite(keep_ratio) or not 0<keep_ratio<=1:
			raise ValueError("Invalid keep ratio")
		before=len(self.memory)
		expired=self.cleanup_expired()
		# Never delete non-expired evidence solely because of an advisory score.
		return {'before':before,'after':len(self.memory),'removed_expired':expired,
			'removed_low_confidence':0,'compression_ratio':len(self.memory)/max(1,before)}

	def age_and_decay_knowledge(self, max_age_boost_hours: int = 24) -> Dict[str, Any]:
		if type(max_age_boost_hours) is not int or max_age_boost_hours<1:
			raise ValueError("Invalid age threshold")
		now=time.time()
		factors=[]
		total=0.0
		for entry in self.memory.values():
			if now-entry.created_at>max_age_boost_hours*3600:
				score=entry.update_confidence_decayed(now)
				total+=entry.resolver_confidence-score
				factors.append(score/entry.resolver_confidence if entry.resolver_confidence else 0)
		self.query_cache.clear()
		return {'entries_decayed':len(factors),'avg_decay_factor':sum(factors)/max(1,len(factors)),'total_decay':total}

	def get_knowledge_stats(self) -> Dict[str, Any]:
		now=time.time()
		entries=list(self.memory.values())
		high=sum(e.update_confidence_decayed(now)>=.7 for e in entries)
		return {'total_entries':len(entries),'fingerprints':len(self.fingerprint_index),
			'expired':sum(e.is_expired(now) for e in entries),
			'recent':sum(0<=now-e.created_at<3600 for e in entries),
			'high_confidence':high,'low_confidence':len(entries)-high,
			'avg_age_hours':sum(max(0,now-e.created_at) for e in entries)/max(1,len(entries))/3600}

# Global instance
_bridge = KnowledgeBridge()

def bridge() -> KnowledgeBridge:
	"""Get the global knowledge bridge."""
	return _bridge

def record_successful_repair(repair_id: str, incident_fingerprint: str, runbook: str, strategy_index: int,
							  confidence: float, evidence: Dict[str, Any]) -> MemoryEntry:
	"""Helper: record a successful repair globally."""
	return _bridge.record_resolver_repair(repair_id, incident_fingerprint, runbook, strategy_index, confidence, evidence)

def observe_user_approval(repair_id: str, chat_session: str, note: str = ""):
	"""Helper: observe user approval globally."""
	_bridge.observe_chat_approval(repair_id, chat_session, note)

def observe_user_rejection(repair_id: str, chat_session: str, reason: str = ""):
	"""Helper: observe user rejection globally."""
	_bridge.observe_chat_rejection(repair_id, chat_session, reason)

def get_recommendations(fingerprint: str) -> List[Tuple[MemoryEntry, float, str]]:
	"""Helper: get top recommendations for an incident fingerprint."""
	return _bridge.get_recommendations_for_fingerprint(fingerprint)

def compress_and_decay():
	"""Helper: compress knowledge and apply time decay."""
	_bridge.compress_knowledge()
	_bridge.age_and_decay_knowledge()

def get_bridge_stats():
	"""Helper: get knowledge bridge statistics."""
	return _bridge.get_knowledge_stats()


class KnowledgeRevisionConflict(RuntimeError):
    """The snapshot changed since it was read; reload before applying feedback."""


class PersistentKnowledgeBridge:
    """Versioned SQLite storage for advisory knowledge snapshots.

    Callers explicitly load and save; never silently overwrite another writer.
    This store cannot grant execution authority.
    """
    MAX_BYTES=16*1024*1024

    def __init__(self,database):
        import sqlite3
        from contextlib import closing
        self.database=database
        with closing(sqlite3.connect(database,timeout=5)) as db,db:
            db.execute("CREATE TABLE IF NOT EXISTS knowledge_bridge_snapshot (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, payload TEXT NOT NULL, updated REAL NOT NULL)")

    def load(self):
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(self.database,timeout=5)) as db:
            row=db.execute("SELECT revision,CASE WHEN length(CAST(payload AS BLOB))<=? THEN payload END FROM knowledge_bridge_snapshot WHERE id=1",(self.MAX_BYTES,)).fetchone()
        if row is None:
            return 0,KnowledgeBridge()
        revision,raw=row
        if type(revision) is not int or revision<1 or raw is None:
            raise ValueError("Invalid persisted knowledge snapshot")
        return revision,KnowledgeBridge.from_dict(json.loads(raw))

    def save(self,bridge,expected_revision):
        import sqlite3
        from contextlib import closing
        if not isinstance(bridge,KnowledgeBridge) or type(expected_revision) is not int or not 0<=expected_revision<2**63-1:
            raise ValueError("Invalid knowledge revision")
        snapshot=bridge.to_dict()
        raw=json.dumps(snapshot,ensure_ascii=True,allow_nan=False,separators=(",",":"))
        if len(raw.encode("utf-8"))>self.MAX_BYTES:
            raise ValueError("Knowledge snapshot exceeds storage limit")
        KnowledgeBridge.from_dict(snapshot)
        with closing(sqlite3.connect(self.database,timeout=5)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            row=db.execute("SELECT revision FROM knowledge_bridge_snapshot WHERE id=1").fetchone()
            actual=row[0] if row else 0
            if actual!=expected_revision:
                raise KnowledgeRevisionConflict("Knowledge revision changed; reload and retry")
            revision=expected_revision+1
            db.execute("INSERT INTO knowledge_bridge_snapshot VALUES (1,?,?,?) ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,payload=excluded.payload,updated=excluded.updated",(revision,raw,time.time()))
        return revision

    def mutate(self,callback):
        """Apply one caller-provided mutation; retry is deliberately explicit."""
        revision,bridge=self.load()
        callback(bridge)
        return self.save(bridge,revision)


def verified_knowledge_recommendations(database,fingerprint,verified_repairs,now=None):
    """Project current verified history into the bridge; feedback is advisory.

    The caller must supply the independently validated infrastructure knowledge
    projection. Stored bridge entries cannot manufacture additional repair proof.
    """
    now=time.time() if now is None else now
    store=PersistentKnowledgeBridge(database)
    revision,stored=store.load()
    current=KnowledgeBridge()
    for repair in verified_repairs[:5]:
        if not isinstance(repair,dict) or repair.get("terminal_verified") is not True or repair.get("authority")!="none":
            continue
        runbook=repair.get("runbook")
        stamp=repair.get("observed")
        if not isinstance(runbook,str) or not runbook or runbook=="unclassified" or type(stamp) not in (int,float) or not math.isfinite(stamp) or not 0<stamp<=now:
            continue
        identity=hashlib.sha256(json.dumps([fingerprint,runbook,stamp],separators=(",",":")).encode()).hexdigest()
        entry=current.record_resolver_repair(identity,fingerprint,runbook,1,0.8,{"terminal_verified":True})
        entry.created_at=stamp
        entry.resolver_timestamp=stamp
        prior=stored.memory.get(identity)
        if prior and (prior.incident_fingerprint,prior.runbook)==(fingerprint,runbook):
            entry.chat_feedback=prior.chat_feedback
            entry.chat_timestamp=prior.chat_timestamp
        if entry.is_expired(now):
            continue
    return [{"repair_id":entry.repair_id,"runbook":entry.runbook,"score":round(score,3),"authority":"none"}
            for entry,score,_ in current.get_recommendations_for_fingerprint(fingerprint,now,max_count=3)]


def record_verified_knowledge_feedback(database,fingerprint,repair_id,verdict,now=None):
    """Authenticated operator feedback, never an execution approval."""
    import re
    if not isinstance(fingerprint,str) or not 0<len(fingerprint)<=256 or not isinstance(repair_id,str) or not re.fullmatch(r"[a-f0-9]{64}",repair_id) or verdict not in ("approved","rejected"):
        raise ValueError("Invalid knowledge feedback")
    now=time.time() if now is None else now
    # Revalidate against durable repair evidence, including rejected repairs.
    if 'infrastructure_knowledge' in globals():
        projection=infrastructure_knowledge(database,fingerprint,now=now)
    else:
        from .infrastructure_knowledge import infrastructure_knowledge as read_knowledge
        projection=read_knowledge(database,fingerprint,now=now)
    matched=None
    for repair in projection["verified_repairs"]:
        runbook=repair.get("runbook")
        stamp=repair.get("observed")
        if repair.get("terminal_verified") is not True or repair.get("authority")!="none" or not isinstance(runbook,str) or runbook=="unclassified" or type(stamp) not in (int,float) or not math.isfinite(stamp) or not 0<stamp<=now or now-stamp>=14*86400:
            continue
        identity=hashlib.sha256(json.dumps([fingerprint,runbook,stamp],separators=(",",":")).encode()).hexdigest()
        if identity==repair_id:
            matched=(runbook,stamp)
            break
    if matched is None:
        raise ValueError("Repair evidence unavailable or expired")
    store=PersistentKnowledgeBridge(database)
    runbook,stamp=matched
    def apply(bridge):
        entry=bridge.record_resolver_repair(repair_id,fingerprint,runbook,1,.8,{"terminal_verified":True})
        entry.created_at=stamp
        entry.resolver_timestamp=stamp
        if entry.chat_feedback==verdict:
            return
        if verdict=="approved":
            bridge.observe_chat_approval(repair_id,"authenticated_operator")
        else:
            bridge.observe_chat_rejection(repair_id,"authenticated_operator")
    revision=store.mutate(apply)
    return {"status":"recorded","revision":revision,"authority":"none"}


def knowledge_reviewable(database,now=None):
    """Bounded operator review list, including rejected repairs."""
    import sqlite3
    from contextlib import closing
    now=time.time() if now is None else now
    if 'infrastructure_knowledge' in globals():
        reader=infrastructure_knowledge
    else:
        from .infrastructure_knowledge import infrastructure_knowledge as reader
    _,stored=PersistentKnowledgeBridge(database).load()
    with closing(sqlite3.connect(database,timeout=5)) as db:
        fingerprints=db.execute("""SELECT fingerprint FROM resolver_outcomes
            WHERE outcome='verified_repair' AND created BETWEEN ? AND ?
            GROUP BY fingerprint ORDER BY MAX(created) DESC,fingerprint LIMIT 20""",(now-14*86400,now)).fetchall()
    result=[]
    seen=set()
    for (fingerprint,) in fingerprints:
        for repair in reader(database,fingerprint,now=now)["verified_repairs"]:
            runbook,stamp=repair.get("runbook"),repair.get("observed")
            if repair.get("terminal_verified") is not True or repair.get("authority")!="none" or not isinstance(runbook,str) or not runbook or runbook=="unclassified" or type(stamp) not in (int,float) or not math.isfinite(stamp) or not 0<stamp<=now or now-stamp>=14*86400:
                continue
            identity=hashlib.sha256(json.dumps([fingerprint,runbook,stamp],separators=(",",":")).encode()).hexdigest()
            if identity in seen:
                continue
            seen.add(identity)
            prior=stored.memory.get(identity)
            verdict=prior.chat_feedback if prior and (prior.incident_fingerprint,prior.runbook)==(fingerprint,runbook) else None
            result.append({"fingerprint":fingerprint,"repair_id":identity,"runbook":runbook,"observed":stamp,"verdict":verdict,"authority":"none"})
    return {"rows":result[:50],"authority":"none"}


def knowledge_feedback_request(database,body):
    if not isinstance(body,dict) or set(body)!={"fingerprint","repair_id","verdict"}:
        raise ValueError("Invalid knowledge feedback request")
    return record_verified_knowledge_feedback(database,body["fingerprint"],body["repair_id"],body["verdict"])
