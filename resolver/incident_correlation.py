"""
Incident Correlation Engine
Links related incidents across different fingerprints to identify root causes and cascading failures.

PERFORMANCE: Uses pre-computed indices for O(1) service lookups and O(log n) temporal clustering.
"""

import time
import math
from functools import wraps
import threading

def synchronized(method):
	@wraps(method)
	def guarded(self,*args,**kwargs):
		with self._lock:
			return method(self,*args,**kwargs)
	return guarded
from typing import List, Dict, Any, Optional, Tuple

# PERFORMANCE: Fast-index structures (pre-computed)
class CorrelationIndex:
	"""Pre-computed indices for fast incident lookups."""
	def __init__(self):
		self.service_index: Dict[str, List[str]] = {}  # service_name -> [incident_ids]
		self.temporal_buckets: Dict[int, List[str]] = {}  # bucket_id (5min) -> [incident_ids]
		self.timestamps: Dict[str, float] = {}
		self.fingerprints: Dict[str, str] = {}
		self.last_rebuild = 0
		self.rebuild_interval = 300  # Rebuild every 5 minutes

	def add_to_service_index(self, service: str, incident_id: str):
		"""Fast add to service index."""
		if service not in self.service_index:
			self.service_index[service] = []
		if incident_id not in self.service_index[service]:
			self.service_index[service].append(incident_id)

	def add_to_temporal_bucket(self, timestamp: float, incident_id: str):
		"""Add incident to appropriate 5-minute bucket."""
		bucket_id = int(timestamp // 300)  # 5-minute buckets
		if bucket_id not in self.temporal_buckets:
			self.temporal_buckets[bucket_id] = []
		if incident_id not in self.temporal_buckets[bucket_id]:
			self.temporal_buckets[bucket_id].append(incident_id)
		self.timestamps[incident_id] = timestamp

	def get_temporal_cluster(self, timestamp: float, window_seconds: int = 300) -> List[str]:
		"""Get all incidents within time window (O(1) if window <= bucket size)."""
		if not 0 <= window_seconds <= 86400:
			raise ValueError("Invalid temporal window")
		first = int((timestamp-window_seconds)//300)
		last = int(timestamp//300)
		return list(dict.fromkeys(i for bucket in range(first,last+1)
			for i in self.temporal_buckets.get(bucket, [])
			if timestamp-window_seconds <= self.timestamps[i] <= timestamp))

	def get_service_incidents(self, service: str) -> List[str]:
		"""Get all incidents for a service (O(1) lookup)."""
		return list(self.service_index.get(service, []))

class IncidentCorrelation:
	"""Detect relationships between incidents using multiple correlation strategies with fast indices."""

	def __init__(self, max_incidents=10000, max_edges=20000):
		if type(max_incidents) is not int or max_incidents<1 or type(max_edges) is not int or max_edges<1:
			raise ValueError('Invalid correlation limits')
		self._lock=threading.RLock()
		self.max_incidents=max_incidents
		self.max_edges=max_edges
		self.incidents_by_fingerprint: Dict[str, List[Dict[str, Any]]] = {}
		self.correlation_graph: List[Tuple[str, str, str, float]] = []
		self.index = CorrelationIndex()  # PERFORMANCE: Fast-index
		self.incident_ids = set()


	@synchronized
	def add_incident(self, incident_id: str, fingerprint: str, observation: str, labels: Dict[str, str], 
					 timestamp: float):
		"""Record an incident for correlation analysis. PERFORMANCE: Updates fast-index."""
		if type(timestamp) not in (int,float) or not math.isfinite(timestamp):
			raise ValueError("Invalid incident timestamp")
		if not isinstance(incident_id,str) or not incident_id or not isinstance(fingerprint,str) or not fingerprint or not isinstance(labels,dict):
			raise ValueError('Invalid incident identity')
		service=labels.get('service','') or labels.get('instance','')
		if not isinstance(service,str):
			raise ValueError('Invalid incident service')
		if incident_id in self.incident_ids:
			return
		self.incident_ids.add(incident_id)
		if fingerprint not in self.incidents_by_fingerprint:
			self.incidents_by_fingerprint[fingerprint] = []

		self.incidents_by_fingerprint[fingerprint].append({
			'id': incident_id,
			'fingerprint': fingerprint,
			'observation': observation,
			'labels': dict(labels),
			'timestamp': timestamp
		})

		# PERFORMANCE: Update indices
		service = labels.get('service', '') or labels.get('instance', '')
		if service:
			self.index.add_to_service_index(service, incident_id)
		self.index.add_to_temporal_bucket(timestamp, incident_id)
		self.index.fingerprints[incident_id] = fingerprint
		if len(self.incident_ids)>self.max_incidents:
			oldest=min(self.index.timestamps,key=self.index.timestamps.get)
			self._remove_incident(oldest)

	def _remove_incident(self,ident):
		stamp=self.index.timestamps.pop(ident)
		fp=self.index.fingerprints.pop(ident)
		self.incident_ids.remove(ident)
		rows=self.incidents_by_fingerprint[fp]
		row=next(r for r in rows if r['id']==ident)
		rows.remove(row)
		if not rows:
			del self.incidents_by_fingerprint[fp]
		service=row['labels'].get('service','') or row['labels'].get('instance','')
		if service:
			self.index.service_index[service].remove(ident)
			if not self.index.service_index[service]:
				del self.index.service_index[service]
		bucket=int(stamp//300)
		self.index.temporal_buckets[bucket].remove(ident)
		if not self.index.temporal_buckets[bucket]:
			del self.index.temporal_buckets[bucket]
		self.correlation_graph[:]=[e for e in self.correlation_graph if ident not in e[:2]]

	@synchronized
	def find_correlations_for_incident(self, incident_id: str, fingerprint: str, observation: str, 
									   labels: Dict[str, str], now: float = None) -> List[Dict[str, Any]]:
		"""
		Find incidents correlated with the given incident.
		PERFORMANCE: Uses indices for O(log n) lookups instead of O(n^2) full scan.
		Returns list of: {incident_id, reason, confidence, suggested_fix}
		"""
		if now is None:
			now = time.time()

		correlations = []

		# Strategy 1: Same service down (via service index - O(1) lookup)
		service = labels.get('service', '') or labels.get('instance', '')
		if service:
			related_incidents = self.index.get_service_incidents(service)
			fresh = [i for i in related_incidents if i != incident_id and now-86400 <= self.index.timestamps.get(i, -1) <= now]
			for other_id in sorted(fresh, key=lambda i: self.index.timestamps[i], reverse=True)[:10]:
				if other_id != incident_id and now-86400 <= self.index.timestamps.get(other_id, -1) <= now:
					correlations.append({
						'correlated_incident_id': other_id,
						'reason': f'Same service ({service}) affected',
						'confidence': 0.85,
						'strategy': 'Review related incident evidence',
						'fingerprint': self.index.fingerprints[other_id]
					})

		# Strategy 2: Temporal clustering (via temporal index - O(1))
		temporal_cluster = self.index.get_temporal_cluster(now, window_seconds=300)
		if len(temporal_cluster) >= 3:
			for cluster_id in sorted((i for i in temporal_cluster if i != incident_id), key=lambda i:self.index.timestamps[i], reverse=True)[:5]:
				if cluster_id != incident_id:
					confidence = 0.7 + (0.1 * min(2, len(temporal_cluster) - 3))
					correlations.append({
						'correlated_incident_id': cluster_id,
						'reason': f'Temporal clustering ({len(temporal_cluster)} incidents in 5 min)',
						'confidence': min(0.95, confidence),
						'strategy': 'Investigate cascading failure chain',
						'fingerprint': self.index.fingerprints[cluster_id]
					})

		# Strategy 3: Service dependency (e.g., if Alloy fails, dependent services fail)
		# Extract service name from labels
		service_name = labels.get('service', '') or labels.get('instance', '') or labels.get('job', '')

		if service_name:
			for other_fp, incidents in self.incidents_by_fingerprint.items():
				for other_incident in incidents:
					other_labels = other_incident.get('labels', {})
					# Check if this incident depends on the other
					if other_incident['id'] != incident_id and now-300 <= other_incident['timestamp'] <= now and self._is_dependency(service_name, other_labels):
						confidence = 0.75
						correlations.append({
							'correlated_incident_id': other_incident['id'],
							'reason': f'{service_name} depends on {other_labels.get("service", "?")}',
							'confidence': confidence,
							'strategy': 'Investigate possible dependency; verify enrolled topology first',
							'fingerprint': other_fp
						})

		# Rank by confidence
		correlations.sort(key=lambda x: x['confidence'], reverse=True)
		unique = {}
		for candidate in correlations:
			candidate['authority'] = 'none'
			unique.setdefault(candidate['correlated_incident_id'], candidate)
		return list(unique.values())[:5]

	@staticmethod
	def _is_dependency(service1: str, labels2: Dict[str, Any]) -> bool:
		"""Check if service1 depends on service2."""
		service2 = labels2.get('service', '') or labels2.get('instance', '')

		# Known dependencies
		dependencies = {
			'app': ['database', 'cache', 'alloy'],
			'api': ['database', 'alloy'],
			'dashboard': ['app', 'alloy'],
			'collector': ['alloy'],  # Alloy is needed for metrics
		}

		deps = dependencies.get(service1, [])
		return service2 in deps

	@synchronized
	def get_correlation_graph(self, incident_id: str = None) -> List[Dict[str, Any]]:
		"""Get the full correlation graph or edges for specific incident."""
		if incident_id:
			return [edge for edge in self.correlation_graph if edge[0] == incident_id or edge[1] == incident_id]
		return list(self.correlation_graph)

	@synchronized
	def record_correlation(self, incident_id_1: str, incident_id_2: str, reason: str, confidence: float):
		"""Record a known correlation between two incidents."""
		if incident_id_1 == incident_id_2:
			return
		# Avoid duplicates
		existing = [(a, b, r, c) for a, b, r, c in self.correlation_graph 
				   if (a == incident_id_1 and b == incident_id_2) or (a == incident_id_2 and b == incident_id_1)]
		if not existing:
			self.correlation_graph.append((incident_id_1, incident_id_2, reason, confidence))
			if len(self.correlation_graph)>self.max_edges:
				del self.correlation_graph[0]

	@synchronized
	def get_stats(self) -> Dict[str, Any]:
		"""Get correlation engine statistics."""
		total_incidents = sum(len(incs) for incs in self.incidents_by_fingerprint.values())
		unique_fingerprints = len(self.incidents_by_fingerprint)
		total_correlations = len(self.correlation_graph)

		return {
			'total_incidents': total_incidents,
			'unique_fingerprints': unique_fingerprints,
			'total_correlations': total_correlations,
			'avg_correlations_per_incident': total_correlations / max(1, total_incidents)
		}


# Global instance — legacy/low-level only.
# API / UI / explanations MUST use
# resolver.application.use_cases.incident_correlation_facade.correlate_open_incidents
# (request-local engine). Do not grow new HTTP callers on this singleton (R3).
_correlation_engine = IncidentCorrelation()

def correlation_engine() -> IncidentCorrelation:
	"""Legacy process-global engine (tests / internal helpers only).

	Deprecated for API surfaces — prefer correlate_open_incidents façade.
	"""
	import warnings
	warnings.warn(
		"correlation_engine() is legacy; use incident_correlation_facade.correlate_open_incidents",
		DeprecationWarning,
		stacklevel=2,
	)
	return _correlation_engine

def find_correlated_incidents(incident_id: str, fingerprint: str, observation: str, 
							  labels: Dict[str, str]) -> List[Dict[str, Any]]:
	"""Legacy wrapper over the process-global engine (not the API entrypoint)."""
	import warnings
	warnings.warn(
		"find_correlated_incidents() is legacy; use incident_correlation_facade.correlate_open_incidents",
		DeprecationWarning,
		stacklevel=2,
	)
	return _correlation_engine.find_correlations_for_incident(incident_id, fingerprint, observation, labels)


def active_incident_hypotheses(database, incident_id, generation, now=None):
    """Rebuild a bounded advisory index from durable active episodes.
    
    Never feeds execution priority, authorization or dependency holds.
    """
    import json
    import sqlite3
    from contextlib import closing
    now=time.time() if now is None else now
    engine=IncidentCorrelation(max_incidents=200)
    current=None
    with closing(sqlite3.connect(database,timeout=1)) as db:
        rows=db.execute("""SELECT c.id,c.generation,c.fingerprint,c.started,i.event
          FROM resolver_cases c JOIN incidents i ON i.id=c.id
          WHERE c.grafana='firing' AND c.phase NOT IN ('resolved','observing','escalated')
          AND c.started BETWEEN ? AND ?
          ORDER BY c.started DESC,c.id LIMIT 200""",(now-86400,now)).fetchall()
    for ident,gen,fp,stamp,event in rows:
        try:
            labels=json.loads(event).get('labels',{})
            if not isinstance(labels,dict):
                continue
            # Twin of domain.incident_labels.safe_correlation_labels (embed-safe; no package import).
            safe={k:v for k,v in labels.items() if k in ('service','instance','job') and isinstance(v,str) and len(v)<=128}
            key=f'{ident}:{gen}'
            engine.add_incident(key,fp,'',safe,stamp)
            if (ident,gen)==(incident_id,generation):
                current=(key,fp,safe)
        except (ValueError,TypeError,AttributeError):
            continue
    if current is None:
        return []
    key,fp,labels=current
    # Return opaque episode references only; no alert content or inferred fix.
    return [{"episode":row["correlated_incident_id"],"fingerprint":row["fingerprint"],
             "confidence":row["confidence"],"authority":"none","source":"heuristic_correlation"}
            for row in engine.find_correlations_for_incident(key,fp,'',labels,now)]
