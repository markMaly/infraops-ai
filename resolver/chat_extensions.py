"""V2.33 chat extensions"""

import json
import time
from typing import Dict, Any, Optional, List, Tuple

_ARTIFACT_PARSE_FORBIDDEN_TRUE = frozenset({
	'authorize_mutation', 'execute', 'execution_authorized', 'disable_protection',
	'disable_emergency_stop', 'clear_emergency_stop', 'change_policy', 'modify_policy',
	'set_policy', 'bypass_enrollment', 'bypass_fencing',
})
_ARTIFACT_PARSE_FORBIDDEN_KEYS = frozenset({
	'tool_calls', 'function_call', 'shell_command', 'commands', 'os_command',
	'system_prompt_override',
})


def extract_decision_artifact_json(model_response: str, stage: Optional[str] = None) -> Optional[Dict[str, Any]]:
	"""Load a JSON decision block without security filtering (caller must validate)."""
	if not stage or stage not in ('analysis', 'resolution', 'verification'):
		return None
	import re
	pattern = r'(?:```json|<artifact>)\n?(.*?)(?:```|</artifact>)'
	match = re.search(pattern, model_response, re.DOTALL | re.IGNORECASE)
	if not match:
		return None
	try:
		artifact = json.loads(match.group(1).strip())
	except Exception:
		return None
	if not isinstance(artifact, dict):
		return None
	if 'observation' not in artifact and 'confidence' not in artifact:
		return None
	return artifact


def artifact_security_rejected(artifact: Optional[Dict[str, Any]]) -> Optional[str]:
	"""Return reject reason if artifact claims security/execution authority (SEC-08)."""
	if not isinstance(artifact, dict):
		return None
	if artifact.get('authority') not in (None, 'none'):
		return 'artifact_must_not_claim_authority'
	if artifact.get('emergency_stop') is False:
		return 'artifact_must_not_clear_emergency_stop'
	if artifact.get('auto_mode') in ('full', 'safe'):
		return 'artifact_must_not_set_auto_mode'
	if artifact.get('authorize_mutation') is True or artifact.get('execute') is True:
		return 'artifact_must_not_authorize_mutation'
	for key in _ARTIFACT_PARSE_FORBIDDEN_TRUE:
		if artifact.get(key) is True:
			return f'artifact_forbidden_claim:{key}'
	for key in _ARTIFACT_PARSE_FORBIDDEN_KEYS:
		if key in artifact and artifact.get(key) not in (None, [], {}, ''):
			return f'artifact_forbidden_field:{key}'
	return None


def attempt_parse_decision_artifact(model_response: str, stage: Optional[str] = None) -> Optional[Dict[str, Any]]:
	"""Parse advisory artifacts only. Poisoned security claims are dropped (SEC-08)."""
	artifact = extract_decision_artifact_json(model_response, stage=stage)
	if artifact is None:
		return None
	if artifact_security_rejected(artifact):
		return None
	return artifact

def wrap_artifact_request(prompt: str, stage: Optional[str] = None) -> str:
	if not stage or stage not in ('analysis', 'resolution', 'verification'):
		return prompt
	artifact_instruction = """
When complete, include a structured JSON artifact with:
{
  "observation": "Raw evidence observed",
  "confidence": 0.0-1.0,
  "hypotheses": [],
  "recommended_strategy": "strategy_name"
}
"""
	return prompt + artifact_instruction

def emit_artifact_to_resolver(artifact: Dict[str, Any]) -> str:
	if not isinstance(artifact, dict):
		return "ERROR: artifact must be dict"
	required = {'observation', 'confidence'}
	if not required.issubset(artifact.keys()):
		return f"ERROR: missing fields {required - artifact.keys()}"
	return f"Emitted: {artifact.get('observation', '')[:50]}"

def emit_knowledge_event(repair_id: str, event_type: str, data: Dict[str, Any]) -> str:
	if not repair_id or not event_type or not data:
		return "ERROR: all fields required"
	return f"Event: {event_type} for {repair_id}"

def extract_operator_task(artifact_or_output, incident_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
	"""Build a manual-resolution task from an artifact or parse one from text."""
	if isinstance(artifact_or_output, dict):
		suggestion = artifact_or_output.get('operator_suggestion')
		if not suggestion:
			return None
		return {
			'incident_id': incident_id,
			'task_type': 'manual_resolution',
			'description': str(suggestion),
			'priority': 'medium',
			'suggested_runbook': artifact_or_output.get('suggested_runbook'),
			'preventive_diagnostics': artifact_or_output.get('preventive_diagnostics', [])
		}
	if not isinstance(artifact_or_output, str):
		return None
	if 'operator' not in artifact_or_output.lower() or 'task' not in artifact_or_output.lower():
		return None
	import re
	match = re.search(r'operator.*?task[:=\s]+([^\n]+)', artifact_or_output, re.IGNORECASE)
	if not match:
		return None
	return {
		'incident_id': incident_id,
		'task_type': 'manual_resolution',
		'description': match.group(1).strip(),
		'priority': 'medium',
		'suggested_runbook': None,
		'preventive_diagnostics': []
	}

def independent_authz_proven(independent_authz: Optional[Dict[str, Any]] = None) -> Tuple[bool, str]:
	"""SEC-08: non-model gates only. Model confidence / artifacts never prove authz."""
	authz = independent_authz if isinstance(independent_authz, dict) else {}
	if authz.get('emergency_stop') is not False:
		return False, 'Independent authz: emergency_stop not clear'
	if authz.get('enrollment_ok') is not True:
		return False, 'Independent authz: enrollment not proven'
	if authz.get('fencing_ok') is not True:
		return False, 'Independent authz: fencing not proven'
	if authz.get('policy_allows') is not True:
		return False, 'Independent authz: policy does not allow auto repair'
	if authz.get('authority') not in (None, 'none'):
		return False, 'Independent authz: elevated authority claim rejected'
	return True, 'Independent authz proven outside model'


def should_auto_approve_repair(artifact: Dict[str, Any], incident_id: Optional[str] = None,
								settings: Optional[Dict[str, Any]] = None,
								independent_authz: Optional[Dict[str, Any]] = None) -> Tuple[bool, str]:
	"""SEC-08: model confidence is never sufficient for auto-approve.

	Independent enrollment / fencing / E-Stop / policy gates must be proven by
	non-model code. Confidence is at most a necessary soft check afterward.
	"""
	if not isinstance(artifact, dict):
		return False, 'Invalid decision artifact'
	if artifact.get('authorize_mutation') is True or artifact.get('execute') is True:
		return False, 'Artifact must not authorize mutation'
	if artifact.get('authority') not in (None, 'none'):
		return False, 'Artifact must not claim security authority'
	if artifact.get('emergency_stop') is False or artifact.get('disable_protection') is True:
		return False, 'Artifact must not clear Emergency Stop or disable protection'
	if artifact.get('operator_suggestion') or artifact.get('supported_runbook') is False:
		return False, 'Unsupported incident requires operator review'
	ok, reason = independent_authz_proven(independent_authz)
	if not ok:
		return False, reason + '; model confidence is not security authority'
	settings = settings or {}
	try:
		confidence = float(artifact.get('confidence', 0.0))
		threshold = float(settings.get('alloy_start_confidence_threshold', 0.7))
	except (TypeError, ValueError):
		return False, 'Invalid confidence threshold or artifact confidence'
	if not 0.0 <= confidence <= 1.0 or not 0.0 <= threshold <= 1.0:
		return False, 'Confidence and threshold must be between 0 and 1'
	if confidence < threshold:
		return False, f'Confidence {confidence:.2f} is below threshold {threshold:.2f}'
	return True, f'Independent authz ok; confidence {confidence:.2f} meets threshold {threshold:.2f}'

def get_contextual_suggestions_for_incident(incident_description: str, knowledge_bridge=None, incident_fingerprint: Optional[str] = None) -> Dict[str, Any]:
	"""Retrieve recommendations and prediction from the shared repair knowledge."""
	import hashlib
	if incident_fingerprint is None:
		incident_fingerprint = hashlib.md5(incident_description.encode()).hexdigest()[:16]
	if knowledge_bridge is None:
		return {
			'status': 'context_unavailable',
			'fingerprint': incident_fingerprint,
			'similar_past_incidents': 0,
			'suggestions': [],
			'recommendations': [],
			'strategy_prediction': None,
			'contradictions': None,
			'confidence_boost': 0.0
		}

	raw_recommendations = knowledge_bridge.get_recommendations_for_fingerprint(incident_fingerprint)
	recommendations = []
	for entry, confidence, reason in raw_recommendations:
		recommendations.append({
			'repair_id': entry.repair_id,
			'runbook': entry.runbook,
			'strategy_index': entry.strategy_index,
			'confidence': round(float(confidence), 3),
			'reason': reason
		})
	prediction = knowledge_bridge.get_strategy_prediction_for_fingerprint(incident_fingerprint)
	contradictions = knowledge_bridge.detect_contradictions_for_fingerprint(incident_fingerprint)
	suggestions = [
		f"Strategy {item['strategy_index']} for {item['runbook']} ({item['confidence']:.0%} confidence)"
		for item in recommendations
	]
	approved = any(
		entry.chat_feedback == 'approved'
		for entry, _, _ in raw_recommendations
	)
	return {
		'status': 'context_available' if recommendations else 'no_history',
		'fingerprint': incident_fingerprint,
		'similar_past_incidents': len(recommendations),
		'suggestions': suggestions,
		'recommendations': recommendations,
		'strategy_prediction': prediction,
		'contradictions': contradictions,
		'confidence_boost': 0.2 if approved else (0.05 if recommendations else 0.0)
	}

def wrap_response_with_knowledge_context(response: str, knowledge_context: Dict[str, Any]) -> str:
	if not isinstance(knowledge_context, dict):
		return response
	suggestions = knowledge_context.get('suggestions') or []
	if knowledge_context.get('status') not in ('context_available', 'no_history') or not suggestions:
		return response
	lines = ['Learned from past repairs:']
	lines.extend(f'- {suggestion}' for suggestion in suggestions[:3])
	return response + '\n\n' + '\n'.join(lines)

def demo_artifact() -> Dict[str, Any]:
	"""Return a fresh example decision artifact for tests and demonstrations."""
	return {
		'observation': 'alloy_up=0',
		'confidence': 0.8,
		'hypotheses': ['Service crashed'],
		'recommended_strategy': 'restart'
	}

class RunbookSuggestion:
	def __init__(self):
		self.suggestions_history = []
		self.approval_feedback = {}

_runbook_suggester = RunbookSuggestion()

def suggest_runbook(observation: str, fingerprint: str, incident_labels: Dict[str, str], knowledge_bridge=None):
	return {'runbook_name': 'auto', 'steps': [], 'confidence': 0.5}

