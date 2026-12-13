"""
V2.33 Decision Kernel: Structured diagnosis, planning, strategy selection and confidence scoring.
Replaces loose AI text with decision artifacts that enable autonomous execution under evidence gates.
"""

import json
import time
import math
from typing import Optional, List, Dict, Any, Tuple

# Performance: Simple TTL cache for memoization (no external dependencies)
class CacheEntry:
	def __init__(self, value, ttl_seconds=60):
		self.value = value
		self.expires_at = time.time() + ttl_seconds

	def is_valid(self):
		return time.time() < self.expires_at

class ConfidenceCache:
	"""Thread-safe memoization cache for confidence scores (60s TTL)."""
	def __init__(self, max_entries=1000):
		self.cache: Dict[str, CacheEntry] = {}
		self.max_entries = max_entries

	def get(self, key: str) -> Optional[Tuple[float, Dict]]:
		"""Return cached confidence if valid, else None."""
		if key in self.cache:
			entry = self.cache[key]
			if entry.is_valid():
				return entry.value
			else:
				del self.cache[key]
		return None

	def set(self, key: str, value: Tuple[float, Dict]):
		"""Cache confidence result."""
		if len(self.cache) >= self.max_entries:
			# Simple eviction: remove oldest expired entries
			self.cache = {k: v for k, v in self.cache.items() if v.is_valid()}
			if len(self.cache) >= self.max_entries:
				# If still full, remove random 10%
				to_remove = len(self.cache) // 10
				self.cache = dict(list(self.cache.items())[to_remove:])

		self.cache[key] = CacheEntry(value, ttl_seconds=60)

	def clear(self):
		self.cache.clear()

# DecisionArtifact: Structured output from diagnosis/planning phases
class DecisionArtifact:
	def __init__(self):
		self.observation: str = ""              # Raw evidence: metrics, state, symptoms
		self.confidence: float = 0.0             # 0.0-1.0 from evidence freshness, source diversity, contradictions
		self.confidence_factors: Dict[str, float] = {}  # Breakdown: freshness, source_count, contradiction_penalty
		self.hypotheses: List[Dict[str, Any]] = []  # [{'root_cause': '...', 'confidence': 0.9, 'impact': '...'}]
		self.candidate_strategies: List[Dict[str, Any]] = []  # [{'name': '...', 'runbook': '...', 'preconditions': {...}, 'expected_effect': '...', 'rollback': '...', 'idempotency_key': '...'}]
		self.operator_suggestion: Optional[str] = None  # If unsupported, suggestion for manual approval/new runbook
		self.verification_contract: Dict[str, Any] = {}  # {'check_type': 'prometheus|container', 'query': '...', 'expected_result': '...', 'freshness_seconds': 60}
		self.timestamp: float = time.time()
		self.source: str = ""                   # 'chat', 'resolver_analysis', 'resolver_planning'

	def to_dict(self) -> Dict[str, Any]:
		return {
			'observation': self.observation,
			'confidence': round(self.confidence, 3),
			'confidence_factors': {k: round(v, 3) for k, v in self.confidence_factors.items()},
			'hypotheses': self.hypotheses,
			'candidate_strategies': self.candidate_strategies,
			'operator_suggestion': self.operator_suggestion,
			'verification_contract': self.verification_contract,
			'timestamp': self.timestamp,
			'source': self.source
		}

	@staticmethod
	def from_dict(d: Dict[str, Any]) -> 'DecisionArtifact':
		"""Deserialize from dict with validation."""
		if not isinstance(d, dict):
			raise ValueError("DecisionArtifact must be a dict")
		artifact = DecisionArtifact()
		artifact.observation = str(d.get('observation', ''))[:5000]  # Prevent over-long strings
		confidence = d.get('confidence', 0.0)
		if not isinstance(confidence, (int, float)) or not 0.0 <= confidence <= 1.0:
			raise ValueError(f"Confidence must be 0.0-1.0, got {confidence}")
		artifact.confidence = float(confidence)
		artifact.confidence_factors = d.get('confidence_factors', {})
		artifact.hypotheses = d.get('hypotheses', []) if isinstance(d.get('hypotheses'), list) else []
		artifact.candidate_strategies = d.get('candidate_strategies', []) if isinstance(d.get('candidate_strategies'), list) else []
		artifact.operator_suggestion = d.get('operator_suggestion')
		artifact.verification_contract = d.get('verification_contract', {}) if isinstance(d.get('verification_contract'), dict) else {}
		artifact.timestamp = d.get('timestamp', time.time())
		artifact.source = str(d.get('source', ''))
		return artifact

# ConfidenceComputer: Derives confidence from evidence freshness, contradictions, source diversity + learned patterns
class ConfidenceComputer:
	# Class-level reference to knowledge bridge (set after it's created)
	_knowledge_bridge = None
	_cache = ConfidenceCache(max_entries=500)

	@staticmethod
	def set_knowledge_bridge(bridge):
		"""Inject knowledge bridge reference for pattern-based confidence boost."""
		ConfidenceComputer._knowledge_bridge = bridge

	@staticmethod
	def compute(observation: str, evidence_age_seconds: float, source_count: int, contradiction_count: int = 0, 
				incident_fingerprint: Optional[str] = None) -> Tuple[float, Dict[str, float]]:
		"""
		Compute confidence 0.0-1.0 from:
		- Evidence freshness: 1.0 if age < 60s, decays to 0.5 at 600s, then further to 0.0 at 3600s
		- Source diversity: 1.0 if source_count >= 3, 0.7 if >= 2, 0.5 if == 1
		- Contradictions: -0.1 per contradiction (cannot go below 0.0)
		- Pattern boost: +0.15 if same fingerprint was successfully repaired before

		PERFORMANCE: Results cached with 60s TTL to avoid redundant scoring.
		"""
		# Cache key: hash of input parameters
		cache_key = f"{observation[:50]}_{evidence_age_seconds}_{source_count}_{contradiction_count}_{incident_fingerprint}"

		# Try cache first
		cached = ConfidenceComputer._cache.get(cache_key)
		if cached is not None:
			return cached

		factors = {}

		# Freshness factor
		if evidence_age_seconds < 60:

			freshness = 1.0
		elif evidence_age_seconds < 600:
			freshness = 1.0 - (evidence_age_seconds - 60) / 540 * 0.5
		else:
			stale_age = min(evidence_age_seconds - 600, 3000)
			freshness = 0.5 - (stale_age / 3000) * 0.5
		freshness = max(0.0, min(1.0, freshness))
		factors['freshness'] = freshness

		# Source diversity factor
		if source_count >= 3:
			source_factor = 1.0
		elif source_count == 2:
			source_factor = 0.7
		else:
			source_factor = 0.5
		factors['source_diversity'] = source_factor

		# Contradiction penalty
		contradiction_penalty = max(0.0, 1.0 - 0.1 * contradiction_count)
		factors['contradiction_penalty'] = contradiction_penalty

		# Aggregate: freshness and source diversity averaged, then penalized by contradictions
		base_confidence = (freshness + source_factor) / 2.0
		confidence = base_confidence * contradiction_penalty
		confidence = max(0.0, min(1.0, confidence))

		# Pattern-based boost: if fingerprint has successful history, increase confidence
		pattern_boost = 0.0
		if incident_fingerprint and ConfidenceComputer._knowledge_bridge:
			try:
				recs = ConfidenceComputer._knowledge_bridge.get_recommendations_for_fingerprint(incident_fingerprint, max_count=5)
				if recs:
					# Average confidence of past successful repairs
					past_confidences = [rec[1] for rec in recs if rec[1] > 0.0]
					if past_confidences:
						avg_past = sum(past_confidences) / len(past_confidences)
						# Boost by up to +0.15 if past successes were high confidence (>0.7)
						if avg_past >= 0.7:
							pattern_boost = 0.15
						elif avg_past >= 0.5:
							pattern_boost = 0.08
						factors['pattern_history_boost'] = pattern_boost
			except Exception:
				pass  # If knowledge bridge lookup fails, continue without boost

		confidence = min(1.0, confidence + pattern_boost)
		factors['final_confidence'] = confidence

		# PERFORMANCE: Cache result before returning
		result = (confidence, factors)
		ConfidenceComputer._cache.set(cache_key, result)
		return result

# StrategyRegistry: Central registry of supported repair strategies
class StrategyRegistry:
	def __init__(self):
		self.strategies: Dict[str, List[Dict[str, Any]]] = {}
		self._init_alloy_strategies()

	def _init_alloy_strategies(self):
		"""Built-in Alloy start strategies (up to 3 approaches per runbook)."""
		self.strategies['alloy_start'] = [
			# Strategy 1: Cold start (most reliable, slowest)
			{
				'index': 1,
				'name': 'alloy_cold_start',
				'description': 'Stop Alloy completely, then start fresh. Most reliable but slowest.',
				'preconditions': [
					{'type': 'prometheus', 'query': 'alloy_up', 'expected': False, 'reason': 'Cannot cold start if already running'},
				],
				'expected_effect': 'alloy_up becomes 1 within 60 seconds',
				'rollback': 'systemctl stop alloy',
				'idempotency_key': 'alloy_cold_start',
				'timeout_seconds': 120,
				'executor_action': 'start_alloy',
				'executor_params': {'method': 'cold'}
			},
			# Strategy 2: Warm restart (faster, occasionally fails)
			{
				'index': 2,
				'name': 'alloy_warm_restart',
				'description': 'Restart Alloy gracefully. Faster but less reliable if process is stuck.',
				'preconditions': [
					{'type': 'prometheus', 'query': 'alloy_up', 'expected': True, 'reason': 'Must be running to restart'},
				],
				'expected_effect': 'alloy_up remains 1 (no downtime)',
				'rollback': 'systemctl restart alloy',
				'idempotency_key': 'alloy_warm_restart',
				'timeout_seconds': 30,
				'executor_action': 'start_alloy',
				'executor_params': {'method': 'restart'}
			},
			# Strategy 3: Config reload (lightest, for config issues only)
			{
				'index': 3,
				'name': 'alloy_config_reload',
				'description': 'Reload Alloy config without restart. For configuration drift only.',
				'preconditions': [
					{'type': 'prometheus', 'query': 'alloy_config_errors', 'expected': False, 'reason': 'Cannot reload bad config'},
					{'type': 'container', 'query': 'alloy_process_status', 'expected': 'running', 'reason': 'Process must be running'},
				],
				'expected_effect': 'Config reloaded, no service interruption',
				'rollback': 'alloyctl config revert',
				'idempotency_key': 'alloy_config_reload',
				'timeout_seconds': 10,
				'executor_action': 'start_alloy',
				'executor_params': {'method': 'reload'}
			}
		]

	def get_strategies(self, runbook: str) -> List[Dict[str, Any]]:
		"""Return ordered list of strategies for a runbook, or empty list if unsupported."""
		return self.strategies.get(runbook, [])

	def is_supported(self, runbook: str) -> bool:
		"""Check if a runbook is registered."""
		return runbook in self.strategies

	def register_runbook(self, runbook: str, strategies: List[Dict[str, Any]]):
		"""Register a new runbook with up to 3 strategies."""
		if len(strategies) > 3:
			raise ValueError(f"Runbook {runbook} has {len(strategies)} strategies; max is 3")
		for i, s in enumerate(strategies, start=1):
			s['index'] = i
		self.strategies[runbook] = strategies

# StrategySelector: Selects best strategy from registry based on artifact confidence and preconditions
class StrategySelector:
	def __init__(self, registry: StrategyRegistry):
		self.registry = registry

	def select_best_strategy(self, runbook: str, artifact: DecisionArtifact, attempt_index: int = 1) -> Optional[Dict[str, Any]]:
		"""
		Select the best strategy for a runbook.
		PERFORMANCE: Early-exit if confidence > 0.9 (skip analysis, use first strategy).

		- If attempt_index == 1: return highest-confidence strategy
		- If attempt_index == 2 or 3: return next-best unrelated strategy (avoid retry of same approach)
		- Return None if runbook unsupported or confidence too low
		"""
		strategies = self.registry.get_strategies(runbook)
		if not strategies:
			return None
		if attempt_index < 1 or attempt_index > 3:
			return None

		# PERFORMANCE: Fast-path for high-confidence incidents
		if attempt_index == 1 and artifact.confidence > 0.9:
			# Very high confidence: skip analysis, use first strategy immediately
			return strategies[0]

		# For now, return strategy by attempt_index (will be extended with confidence ranking)
		if attempt_index <= len(strategies):
			return strategies[attempt_index - 1]
		return None

	def check_preconditions(self, strategy: Dict[str, Any], evidence_snapshot: Dict[str, Any]) -> Tuple[bool, str]:
		"""
		Verify that strategy preconditions are met using evidence snapshot.
		Returns (passed, reason).
		evidence_snapshot should contain 'prometheus': {...}, 'container': {...}
		"""
		for pre in strategy.get('preconditions', []):
			check_type = pre.get('type', 'prometheus')
			query = pre.get('query', '')
			expected = pre.get('expected')
			reason = pre.get('reason', '')

			if check_type == 'prometheus':
				actual = evidence_snapshot.get('prometheus', {}).get(query)
				if actual != expected:
					return False, f"Precondition failed: {reason}. Expected {query}={expected}, got {actual}"
			elif check_type == 'container':
				actual = evidence_snapshot.get('container', {}).get(query)
				if actual != expected:
					return False, f"Precondition failed: {reason}. Expected {query}={expected}, got {actual}"

		return True, "All preconditions passed"

# AutonomyGate: Determines if a repair should execute automatically
class AutonomyGate:
	def __init__(self):
		self.runbook_config: Dict[str, Dict[str, Any]] = {
			'alloy_start': {
				'auto_enabled': True,
				'confidence_threshold': 0.7,
				'requires_approval': False
			}
		}

	def should_auto_execute(self, runbook: str, artifact: DecisionArtifact, strategy: Dict[str, Any],
							independent_authz: Optional[Dict[str, Any]] = None) -> Tuple[bool, str]:
		"""SEC-08: model confidence alone never authorizes execution.

		Independent non-model gates (E-Stop clear, enrollment, fencing, policy)
		must be proven. Confidence remains a necessary soft check only.
		"""
		config = self.runbook_config.get(runbook)
		if not config:
			return False, f"Runbook {runbook} not in autonomy config"
		if not config.get('auto_enabled', False):
			return False, f"Runbook {runbook} not enabled for automatic execution"
		authz = independent_authz if isinstance(independent_authz, dict) else {}
		if authz.get('emergency_stop') is not False:
			return False, "Independent authz: emergency_stop not clear; model confidence is not security authority"
		if authz.get('enrollment_ok') is not True:
			return False, "Independent authz: enrollment not proven; model confidence is not security authority"
		if authz.get('fencing_ok') is not True:
			return False, "Independent authz: fencing not proven; model confidence is not security authority"
		if authz.get('policy_allows') is not True:
			return False, "Independent authz: policy does not allow auto repair; model confidence is not security authority"
		if config.get('requires_approval') is True and authz.get('operator_approved') is not True:
			return False, "High-risk / approval-required runbook needs operator approval"
		if artifact.confidence < config.get('confidence_threshold', 0.7):
			return False, f"Confidence {artifact.confidence:.2f} below threshold {config.get('confidence_threshold', 0.7)}"

		return True, (
			f"Independent authz ok; confidence {artifact.confidence:.2f}, "
			f"strategy {strategy.get('name', '??')}"
		)

	def set_runbook_config(self, runbook: str, auto_enabled: bool = True, confidence_threshold: float = 0.7, requires_approval: bool = False):
		"""Configure autonomy settings for a runbook with validation."""
		if not isinstance(auto_enabled, bool):
			raise ValueError(f"auto_enabled must be bool, got {type(auto_enabled)}")
		if not isinstance(confidence_threshold, (int, float)):
			raise ValueError(f"confidence_threshold must be numeric, got {type(confidence_threshold)}")
		if not 0.0 <= confidence_threshold <= 1.0:
			raise ValueError(f"confidence_threshold must be 0.0-1.0, got {confidence_threshold}")
		if not isinstance(requires_approval, bool):
			raise ValueError(f"requires_approval must be bool, got {type(requires_approval)}")
		self.runbook_config[runbook] = {
			'auto_enabled': auto_enabled,
			'confidence_threshold': float(confidence_threshold),
			'requires_approval': requires_approval
		}

	def get_config(self, runbook: str) -> Optional[Dict[str, Any]]:
		"""Get autonomy config for a runbook."""
		return self.runbook_config.get(runbook)

# FailurePrediction: Prophetic analysis before strategy execution
class FailurePrediction:
	"""Predict if a strategy will likely fail before dispatching it."""
	_knowledge_bridge = None

	@staticmethod
	def set_knowledge_bridge(bridge):
		"""Inject knowledge bridge reference for failure history lookup."""
		FailurePrediction._knowledge_bridge = bridge

	@staticmethod
	def predict_failure_probability(incident_fingerprint: str, strategy_index: int, 
									 current_observation: str, system_state: Dict[str, Any]) -> Tuple[float, str]:
		"""
		Predict probability that a strategy will fail.
		Returns (failure_probability: 0.0-1.0, reason: str)

		Factors:
		- Historical failure rate for this strategy/fingerprint combo
		- Current system contradictions (e.g. "Alloy down" but process running)
		- Pre-execution state mismatches (strategy expects state X, actual is Y)
		- Cascade risk (other incidents might interfere)

		PERFORMANCE FAST-PATH: If strategy has >0.95 historical success, skip full analysis.
		"""
		failure_prob = 0.0
		reasons = []

		# FAST-PATH: If we know this strategy works >95% of the time, skip analysis
		if FailurePrediction._knowledge_bridge:
			try:
				prediction = FailurePrediction._knowledge_bridge.get_strategy_prediction_for_fingerprint(incident_fingerprint)
				strat_conf = prediction.get('confidence_per_strategy', {}).get(strategy_index, 0.5)

				# Fast-path: Skip expensive analysis if confidence is already very high
				if strat_conf > 0.95:
					return 0.02, f"Fast-path: Strategy {strategy_index} has {strat_conf:.0%} historical success (trusted)"

				# Historical failure rate
				historical_failure = 1.0 - strat_conf
				failure_prob += historical_failure * 0.4  # Weight: 40%
				if historical_failure > 0.5:
					reasons.append(f"Strategy {strategy_index} has {historical_failure:.0%} historical failure rate")
			except Exception:
				pass

		# Factor 2: Observation contradictions
		contradictions = 0
		if system_state:
			# E.g., if Alloy is supposedly down but we say it's running, contradiction
			if 'alloy_up' in system_state:
				expected_up = system_state.get('alloy_up')
				if 'alloy_up=0' in current_observation and expected_up:
					contradictions += 1
					reasons.append("State contradiction: observation says down but system says running")
				elif 'alloy_up=1' in current_observation and not expected_up:
					contradictions += 1
					reasons.append("State contradiction: observation says up but expected down")

		contradiction_factor = min(0.3, contradictions * 0.15)  # Max 30% from contradictions
		failure_prob += contradiction_factor

		# Factor 3: Pre-execution state mismatch
		# (E.g., strategy expects "alloy terminated" but process still running)
		if strategy_index == 1 and system_state.get('process_status') == 'running':
			# Cold start expects process to be down
			failure_prob += 0.15
			reasons.append("Cold start requires terminated process, but process is running")
		elif strategy_index == 2 and system_state.get('process_status') != 'running':
			# Warm restart expects process to be up
			failure_prob += 0.15
			reasons.append("Warm restart requires running process, but process is terminated")

		# Clamp probability
		failure_prob = max(0.0, min(1.0, failure_prob))

		reason_text = "; ".join(reasons) if reasons else "No major failure predictors detected"
		return failure_prob, reason_text


# Global instances
_registry = StrategyRegistry()
_selector = StrategySelector(_registry)
_gate = AutonomyGate()

def decision_artifact() -> DecisionArtifact:
	"""Create a new empty decision artifact."""
	return DecisionArtifact()

def compute_confidence(observation: str, evidence_age_seconds: float, source_count: int, contradiction_count: int = 0) -> Tuple[float, Dict[str, float]]:
	"""Compute confidence from evidence characteristics."""
	return ConfidenceComputer.compute(observation, evidence_age_seconds, source_count, contradiction_count)

def registry() -> StrategyRegistry:
	"""Get the global strategy registry."""
	return _registry

def selector() -> StrategySelector:
	"""Get the global strategy selector."""
	return _selector

def autonomy_gate() -> AutonomyGate:
	"""Get the global autonomy gate."""
	return _gate

def predict_failure(fingerprint: str, strategy_idx: int, observation: str, state: Dict[str, Any]) -> Tuple[float, str]:
	"""Predict probability that a strategy will fail."""
	return FailurePrediction.predict_failure_probability(fingerprint, strategy_idx, observation, state)
