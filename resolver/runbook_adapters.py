"""
V2.33 Runbook Adapters: Verification, precondition checking and extensible repair execution.
Maps generic runbook intents (e.g., 'alloy_start') to deterministic executor calls and health checks.
"""

import json
import time
from typing import Dict, Any, List, Tuple, Callable, Optional

# VerificationAdapter: Independent health check after repair execution
class VerificationAdapter:
	"""
	Performs independent checks to confirm repair worked.
	Never uses Grafana recovered status alone; always requires fresh independent evidence.
	"""
	def __init__(self, adapter_type: str, query: str, expected_result: Any, max_age_seconds: int = 60):
		self.adapter_type = adapter_type  # 'prometheus', 'container', 'http', 'custom'
		self.query = query
		self.expected_result = expected_result
		self.max_age_seconds = max_age_seconds
		self.last_result: Optional[Dict[str, Any]] = None
		self.last_check_time: float = 0.0

	def verify(self, check_fn: Callable) -> Tuple[bool, str, Dict[str, Any]]:
		"""
		Run independent verification check.
		check_fn should be a callable that performs the actual check and returns (actual_result, metadata).
		Returns (passed, reason, metadata).
		"""
		try:
			actual_result, metadata = check_fn(self.query)
			self.last_check_time = time.time()
			self.last_result = {
				'adapter_type': self.adapter_type,
				'query': self.query,
				'expected': self.expected_result,
				'actual': actual_result,
				'passed': actual_result == self.expected_result,
				'timestamp': self.last_check_time,
				'metadata': metadata
			}

			if actual_result == self.expected_result:
				return True, f"Verification passed: {self.adapter_type} query '{self.query}' = {actual_result}", self.last_result
			else:
				return False, f"Verification failed: {self.adapter_type} query '{self.query}' expected {self.expected_result}, got {actual_result}", self.last_result
		except Exception as e:
			return False, f"Verification error: {str(e)}", {'error': str(e), 'adapter_type': self.adapter_type}

	def is_fresh(self) -> bool:
		"""Check if last verification is within max_age_seconds."""
		if not self.last_check_time:
			return False
		return time.time() - self.last_check_time <= self.max_age_seconds

	def to_dict(self) -> Dict[str, Any]:
		return {
			'adapter_type': self.adapter_type,
			'query': self.query,
			'expected_result': self.expected_result,
			'max_age_seconds': self.max_age_seconds,
			'last_result': self.last_result
		}

# RunbookMeta: Metadata for a single runbook (e.g., Alloy start)
class RunbookMeta:
	"""
	Metadata for a repairable incident type. Example: 'InfraOps Alloy stopped'.
	Contains strategies, verification adapters, escalation rules, preconditions.
	"""
	def __init__(self, incident_type: str, runbook_name: str):
		self.incident_type = incident_type                # e.g., 'InfraOps Alloy stopped'
		self.runbook_name = runbook_name                  # e.g., 'alloy_start'
		self.strategies: List[Dict[str, Any]] = []        # From StrategyRegistry
		self.verification_adapters: List[VerificationAdapter] = []
		self.max_attempt_limit: int = 3                   # Global limit
		self.attempt_cooldown_seconds: int = 3600         # Wait between attempts
		self.verification_wait_seconds: int = 180         # Wait for health evidence
		self.deadline_seconds: int = 14400                # Overall deadline (4 hours)
		self.escalation_hints: List[str] = []             # Suggestions if all strategies fail

	def add_strategy(self, strategy: Dict[str, Any]):
		"""Add a repair strategy with validation."""
		if not isinstance(strategy, dict):
			raise ValueError("Strategy must be a dict")
		required_keys = {'name', 'description', 'expected_effect', 'idempotency_key', 'timeout_seconds', 'executor_action', 'executor_params'}
		if not required_keys.issubset(strategy.keys()):
			missing = required_keys - set(strategy.keys())
			raise ValueError(f"Strategy missing required keys: {missing}")
		if not 1 <= strategy.get('timeout_seconds', 0) <= 3600:
			raise ValueError(f"Strategy timeout_seconds must be 1-3600, got {strategy.get('timeout_seconds')}")
		self.strategies.append(strategy)

	def add_verification_adapter(self, adapter: VerificationAdapter):
		"""Add independent health check."""
		self.verification_adapters.append(adapter)

	def to_dict(self) -> Dict[str, Any]:
		return {
			'incident_type': self.incident_type,
			'runbook_name': self.runbook_name,
			'strategy_count': len(self.strategies),
			'verification_adapter_count': len(self.verification_adapters),
			'max_attempt_limit': self.max_attempt_limit,
			'attempt_cooldown_seconds': self.attempt_cooldown_seconds,
			'verification_wait_seconds': self.verification_wait_seconds,
			'deadline_seconds': self.deadline_seconds,
			'escalation_hints': self.escalation_hints
		}

# AlloyStartRunbook: Concrete runbook for Alloy service recovery
class AlloyStartRunbook(RunbookMeta):
	"""
	Repair 'InfraOps Alloy stopped' incidents by restarting the Alloy service.
	"""
	def __init__(self):
		super().__init__('InfraOps Alloy stopped', 'alloy_start')

		# Three distinct strategies (from v233_kernel.py StrategyRegistry)
		self.strategies = [
			{
				'index': 1,
				'name': 'alloy_cold_start',
				'description': 'Stop completely, then start fresh',
				'preconditions': [
					{'type': 'prometheus', 'query': 'alloy_up', 'expected': 0}
				],
				'expected_effect': 'alloy_up becomes 1',
				'idempotency_key': 'alloy_cold_start_v1',
				'timeout_seconds': 120,
				'executor_action': 'start_alloy',
				'executor_params': {'method': 'cold'}
			},
			{
				'index': 2,
				'name': 'alloy_warm_restart',
				'description': 'Graceful restart',
				'preconditions': [
					{'type': 'prometheus', 'query': 'alloy_up', 'expected': 1}
				],
				'expected_effect': 'alloy_up remains 1',
				'idempotency_key': 'alloy_warm_restart_v1',
				'timeout_seconds': 30,
				'executor_action': 'start_alloy',
				'executor_params': {'method': 'restart'}
			},
			{
				'index': 3,
				'name': 'alloy_config_reload',
				'description': 'Reload config without restart',
				'preconditions': [
					{'type': 'container', 'query': 'alloy_process_status', 'expected': 'running'}
				],
				'expected_effect': 'Config reloaded',
				'idempotency_key': 'alloy_config_reload_v1',
				'timeout_seconds': 10,
				'executor_action': 'start_alloy',
				'executor_params': {'method': 'reload'}
			}
		]

		# Verification: independent health checks
		self.verification_adapters = [
			VerificationAdapter('prometheus', 'alloy_up', 1, max_age_seconds=60),
			VerificationAdapter('prometheus', 'alloy_process_uptime_seconds', 60, max_age_seconds=120),  # Still < 120s old is fresh
			VerificationAdapter('container', 'alloy_log_recent_errors', 0, max_age_seconds=180)  # No recent errors
		]

		self.max_attempt_limit = 3
		self.attempt_cooldown_seconds = 3600
		self.verification_wait_seconds = 180
		self.deadline_seconds = 14400
		self.escalation_hints = [
			"Check Alloy service logs for persistent errors",
			"Verify host resources (CPU, memory, disk)",
			"Consider manual restart if automated attempts exhaust",
			"Escalate to on-call engineer if timeout or repeated failures"
		]

# RunbookExecutor: Translates strategy to executor RPC call
class RunbookExecutor:
	"""
	Translates a strategy (name, params) to a device_rpc call.
	Never execute arbitrary model output; only pre-registered strategies.
	"""
	def __init__(self):
		self.supported_actions: Dict[str, Callable] = {
			'alloy_start': self._alloy_start_rpc
		}

	def execute_strategy(self, strategy: Dict[str, Any], incident_id: str) -> Dict[str, Any]:
		"""
		Execute a strategy through executor RPC.
		Returns {'status': 'pending|executed|failed|error', 'id': operation_id, ...}.
		"""
		runbook_name = strategy.get('runbook_name', 'unknown')  # Will be set by caller
		executor_action = strategy.get('executor_action', '')
		params = strategy.get('executor_params', {})

		if executor_action not in self.supported_actions:
			raise ValueError(f"Executor action {executor_action} not registered")

		try:
			return self.supported_actions[executor_action](incident_id, params)
		except Exception as e:
			return {
				'status': 'error',
				'error': str(e),
				'incident': incident_id
			}

	def _alloy_start_rpc(self, incident_id: str, params: Dict[str, Any]) -> Dict[str, Any]:
		"""
		RPC to executor for Alloy start.
		In live system, calls device_rpc({
			'_ui': 'incident_runbook',
			'incident': incident_id,
			'alertname': 'InfraOps Alloy stopped',
			'action': 'start_alloy',
			'method': 'cold|restart|reload'
		}).
		Returns operation metadata from executor.
		"""
		# This function is a template; in actual runtime, it uses device_rpc from app.py
		# For testing, it should be injected/mocked
		return {
			'status': 'pending',
			'id': f"incident_runbook_{incident_id}",
			'alertname': 'InfraOps Alloy stopped',
			'action': 'start_alloy',
			'method': params.get('method', 'cold')
		}

	def set_rpc_handler(self, executor_action: str, handler: Callable):
		"""
		Register or override the RPC handler for an executor action.
		Used in testing and configuration.
		"""
		self.supported_actions[executor_action] = handler

# RunbookRegistry: Central registry of supported runbooks
class RunbookRegistry:
	def __init__(self):
		self.runbooks: Dict[str, RunbookMeta] = {}
		self.executor = RunbookExecutor()
		self._init_default_runbooks()

	def _init_default_runbooks(self):
		"""Register built-in runbooks."""
		alloy = AlloyStartRunbook()
		self.runbooks['alloy_start'] = alloy

	def get_runbook(self, runbook_name: str) -> Optional[RunbookMeta]:
		"""Get metadata for a runbook."""
		return self.runbooks.get(runbook_name)

	def register_runbook(self, runbook: RunbookMeta):
		"""Register a new runbook."""
		self.runbooks[runbook.runbook_name] = runbook

	def is_supported(self, runbook_name: str) -> bool:
		"""Check if a runbook is registered."""
		return runbook_name in self.runbooks

	def list_supported(self) -> List[str]:
		"""List all supported runbook names."""
		return list(self.runbooks.keys())

	def execute_strategy(self, runbook_name: str, strategy: Dict[str, Any], incident_id: str) -> Dict[str, Any]:
		"""Execute a strategy for a runbook through the executor."""
		if not self.is_supported(runbook_name):
			raise ValueError(f"Runbook {runbook_name} not supported")

		return self.executor.execute_strategy(strategy, incident_id)

# Global instance
_registry = RunbookRegistry()

def registry() -> RunbookRegistry:
	"""Get the global runbook registry."""
	return _registry

def get_alloy_runbook() -> AlloyStartRunbook:
	"""Get the Alloy start runbook (commonly used in tests)."""
	return _registry.get_runbook('alloy_start')
