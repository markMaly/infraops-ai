"""
V2.33 Knowledge Bridge: Bidirectional learning and shared memory between chat and resolver.
Tracks provenance, confidence, TTL and contradiction detection.
"""

import json
import time
import hashlib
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
		if not 1 <= strategy_index <= 3:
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
		return (now - self.created_at) > self.ttl_seconds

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
			'resolver_confidence': round(self.resolver_confidence, 3),
			'resolver_timestamp': self.resolver_timestamp,
			'resolver_evidence': self.resolver_evidence,
			'chat_feedback': self.chat_feedback,
			'chat_timestamp': self.chat_timestamp,
			'chat_session': self.chat_session,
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
			if entry.is_expired(now):
				continue  # Expired entries not recommended

			# Base confidence
			conf = entry.update_confidence_decayed(now)

			# Boost if approved by chat
			if entry.chat_feedback == 'approved':
				conf = min(1.0, conf + 0.2)
				reason = f"Approved by user in session {entry.chat_session}"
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
		entry = MemoryEntry(repair_id, incident_fingerprint, runbook, strategy_index)
		entry.resolver_confidence = confidence
		entry.resolver_evidence = evidence
		entry.resolver_serial = serial

		self.memory[repair_id] = entry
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

		self.events.append({
			'event_type': EventType.CHAT_OBSERVED_USER_REJECTION.value,
			'timestamp': time.time(),
			'repair_id': repair_id,
			'chat_session': chat_session,
			'reason': reason
		})

	def get_recommendations_for_fingerprint(self, incident_fingerprint: str, now: Optional[float] = None) -> List[Tuple[MemoryEntry, float, str]]:
		"""
		Get top recommendations for an incident fingerprint.
		Used by resolver to find similar past incidents and suggest strategies.
		"""
		repair_ids = self.fingerprint_index.get(incident_fingerprint, [])
		entries = [self.memory[rid] for rid in repair_ids if rid in self.memory]

		rec_set = RecommendationSet(incident_fingerprint)
		for entry in entries:
			rec_set.add_entry(entry)

		return rec_set.get_top_recommendations(now, max_count=3)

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
		"""
		Analyze history to predict which strategy is most likely to succeed.
		Returns: {best_strategy_index: int, confidence_per_strategy: {1: 0.8, 2: 0.5, ...}, recommendation: str}
		"""
		repair_ids = self.fingerprint_index.get(incident_fingerprint, [])
		strategy_stats: Dict[int, List[float]] = {1: [], 2: [], 3: []}

		now = time.time()
		for rid in repair_ids:
			entry = self.memory.get(rid)
			if entry and not entry.is_expired(now):
				conf = entry.update_confidence_decayed(now)
				# Boost confidence if user approved
				if entry.chat_feedback == 'approved':
					conf = min(1.0, conf + 0.2)
				# Penalties for rejections are already in recommendation ranking
				strategy_stats[entry.strategy_index].append(conf)

		# Calculate average confidence per strategy
		strategy_scores = {}
		for strategy_idx in [1, 2, 3]:
			confidences = strategy_stats[strategy_idx]
			if confidences:
				strategy_scores[strategy_idx] = {
					'avg_confidence': sum(confidences) / len(confidences),
					'success_count': len(confidences),
					'approval_rate': len([c for c in confidences if c > 0.7]) / len(confidences)
				}

		if not strategy_scores:
			return {
				'best_strategy_index': 1,  # Default to first strategy
				'confidence_per_strategy': {1: 0.5, 2: 0.5, 3: 0.5},
				'recommendation': 'No history for this fingerprint; try strategy 1 (most reliable)'
			}

		best_idx = max(strategy_scores.keys(), key=lambda k: strategy_scores[k]['avg_confidence'])

		# PERFORMANCE: Cache this result (frequent lookups for same fingerprint)
		cache_key = f"strategy_pred_{incident_fingerprint}"
		result = {
			'best_strategy_index': best_idx,
			'confidence_per_strategy': {k: v['avg_confidence'] for k, v in strategy_scores.items()},
			'recommendation': f'Strategy {best_idx} succeeded {strategy_scores[best_idx]["success_count"]} times (avg confidence {strategy_scores[best_idx]["avg_confidence"]:.2f})'
		}
		self.query_cache[cache_key] = (result, time.time())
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
			cache_key = f"recs_{fp}"
			if cache_key in self.query_cache:
				cached_result, cached_time = self.query_cache[cache_key]
				if now - cached_time < 60:
					results[fp] = cached_result
					continue

			# Fetch fresh
			recs = self.get_recommendations_for_fingerprint(fp, max_count)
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
		"""Invalidate cache when knowledge updates (e.g., new repair recorded)."""
		keys_to_remove = [k for k in self.query_cache.keys() if fingerprint in k]
		for k in keys_to_remove:
			del self.query_cache[k]
		best_score = strategy_scores[best_idx]['avg_confidence']

		confidence_map = {}
		for idx in [1, 2, 3]:
			if idx in strategy_scores:
				confidence_map[idx] = round(strategy_scores[idx]['avg_confidence'], 2)
			else:
				confidence_map[idx] = 0.5  # Neutral default for untested strategies

		if best_score >= 0.85:
			recommendation = f"Strategy {best_idx} highly recommended ({best_score:.1%} success rate)"
		elif best_score >= 0.7:
			recommendation = f"Strategy {best_idx} recommended ({best_score:.1%} success rate)"
		else:
			recommendation = f"Strategy {best_idx} tested but low success; consider alternatives"

		return {
			'best_strategy_index': best_idx,
			'confidence_per_strategy': confidence_map,
			'recommendation': recommendation,
			'strategy_stats': strategy_scores
		}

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
		"""Export memory for persistence."""
		return {
			'entries': {rid: entry.to_dict() for rid, entry in self.memory.items()},
			'fingerprint_index': self.fingerprint_index,
			'stats': self.get_memory_stats(),
			'cleanup_expired_count': self.cleanup_expired()
		}

	@staticmethod
	def from_dict(d: Dict[str, Any]) -> 'KnowledgeBridge':
		"""Restore memory from persistence."""
		bridge = KnowledgeBridge()
		# Re-create entries from dict (in real implementation, would deserialize fully)
		# For now, this is a skeletal implementation
		return bridge

	def compress_knowledge(self, keep_ratio: float = 0.8) -> Dict[str, Any]:
		"""
		Compress memory by keeping only high-confidence patterns and removing noise.
		Returns statistics about compression (memory before/after, entries removed).
		"""
		now = time.time()
		before_count = sum(len(entries) for entries in self.memory.values())

		compressed = {}
		removed_low_confidence = 0
		removed_expired = 0

		for fingerprint, entries in self.memory.items():
			compressed_entries = []
			for entry in entries:
				# Remove entries that are:
				# 1. Expired (past TTL)
				age = now - entry.created_at
				if age > entry.ttl_seconds:
					removed_expired += 1
					continue

				# 2. Very low confidence and old (noise)
				if entry.resolver_confidence < 0.3 and age > 86400:  # 24 hours
					removed_low_confidence += 1
					continue

				# 3. Contradicted (we found better strategy later)
				if entry in self.contradicted_entries.get(fingerprint, []):
					removed_low_confidence += 1
					continue

				# Keep this entry
				compressed_entries.append(entry)

			if compressed_entries:
				compressed[fingerprint] = compressed_entries

		# Apply compression
		self.memory = compressed
		after_count = sum(len(entries) for entries in self.memory.values())

		return {
			'before': before_count,
			'after': after_count,
			'removed_expired': removed_expired,
			'removed_low_confidence': removed_low_confidence,
			'compression_ratio': after_count / max(1, before_count)
		}

	def age_and_decay_knowledge(self, max_age_boost_hours: int = 24) -> Dict[str, Any]:
		"""
		Reduce confidence of old entries gradually (time decay).
		Entries older than max_age_boost_hours get confidence decay factor.
		"""
		now = time.time()
		max_age_seconds = max_age_boost_hours * 3600
		decay_stats = {
			'entries_decayed': 0,
			'avg_decay_factor': 0.0,
			'total_decay': 0.0
		}

		total_decay = 0.0
		for fingerprint, entries in self.memory.items():
			for entry in entries:
				age = now - entry.resolver_timestamp

				# Linear decay: 1.0 at 0 hours, 0.7 at 24 hours, 0.5 at 48 hours
				if age > max_age_seconds:
					hours_old = age / 3600.0
					decay_factor = max(0.3, 1.0 - (hours_old / (24.0 * 2)))  # Floor at 0.3

					original_confidence = entry.resolver_confidence
					entry.resolver_confidence = original_confidence * decay_factor

					total_decay += (original_confidence - entry.resolver_confidence)
					decay_stats['entries_decayed'] += 1

		if decay_stats['entries_decayed'] > 0:
			decay_stats['avg_decay_factor'] = 1.0 - (total_decay / (0.7 * decay_stats['entries_decayed']))
			decay_stats['total_decay'] = total_decay

		return decay_stats

	def get_knowledge_stats(self) -> Dict[str, Any]:
		"""Get statistics about current knowledge store."""
		now = time.time()
		total_entries = 0
		expired_entries = 0
		high_confidence = 0
		low_confidence = 0
		recent_entries = 0

		for fingerprint, entries in self.memory.items():
			for entry in entries:
				total_entries += 1
				age = now - entry.created_at

				if age > entry.ttl_seconds:
					expired_entries += 1
				if age < 3600:  # Less than 1 hour old
					recent_entries += 1
				if entry.resolver_confidence >= 0.7:
					high_confidence += 1
				else:
					low_confidence += 1

		return {
			'total_entries': total_entries,
			'fingerprints': len(self.memory),
			'expired': expired_entries,
			'recent': recent_entries,
			'high_confidence': high_confidence,
			'low_confidence': low_confidence,
			'avg_age_hours': sum(now - e.created_at for fp, entries in self.memory.items() 
								   for e in entries) / max(1, total_entries) / 3600
		}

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
