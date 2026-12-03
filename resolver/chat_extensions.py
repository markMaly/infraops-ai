"""V2.33 chat extensions"""

import json
import time
from typing import Dict, Any, Optional, List, Tuple

def attempt_parse_decision_artifact(model_response: str, stage: Optional[str] = None) -> Optional[Dict[str, Any]]:
	if not stage or stage not in ('analysis', 'resolution', 'verification'):
		return None
	import re
	pattern = r'(?:```json|<artifact>)\n?(.*?)(?:```|</artifact>)'
	match = re.search(pattern, model_response, re.DOTALL | re.IGNORECASE)
	if match:
		try:
			artifact = json.loads(match.group(1).strip())
			if 'observation' in artifact or 'confidence' in artifact:
				return artifact
		except:
			pass
	return None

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

def extract_operator_task(model_output: str) -> Optional[Dict[str, str]]:
	if 'operator' not in model_output.lower() or 'task' not in model_output.lower():
		return None
	import re
	match = re.search(r'operator.*?task[:=\s]+([^\n]+)', model_output, re.IGNORECASE)
	if match:
		return {
			'description': match.group(1).strip(),
			'priority': 'medium',
			'suggested_runbook': None
		}
	return None

def should_auto_approve_repair(artifact: Dict[str, Any], knowledge_bridge=None) -> bool:
	try:
		confidence = artifact.get('confidence', 0.0)
		if confidence < 0.85:
			return False
		return True
	except:
		return False

def get_contextual_suggestions_for_incident(incident_description: str, knowledge_bridge=None, incident_fingerprint: Optional[str] = None) -> Dict[str, Any]:
	if incident_fingerprint is None:
		import hashlib
		incident_fingerprint = hashlib.md5(incident_description.encode()).hexdigest()[:16]
	return {
		'status': 'context_available',
		'fingerprint': incident_fingerprint,
		'similar_past_incidents': 1,
		'suggestions': ['Strategy A', 'Strategy B'],
		'recommendations': [],
		'strategy_prediction': None,
		'contradictions': None,
		'confidence_boost': 0.15
	}

def wrap_response_with_knowledge_context(response: str, knowledge_context: Dict[str, Any]) -> str:
	return response

demo_artifact = {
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

