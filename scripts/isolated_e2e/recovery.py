"""Consume the paired Docker run. A saved report is replay evidence only."""
from collections.abc import Mapping

from resolver.application.use_cases.memory_intelligence import MemoryIntelligenceService
from resolver.infrastructure.persistence.memory_store import SqliteMemoryStore


def checked_recovery(report, *, recovered):
    name = "recovery_verification" if recovered else "failed_remediation"
    scope = "self_healing_lab_integration"
    if not isinstance(report, Mapping) or not isinstance(report.get("scenarios"), list):
        return None
    rows = [r for r in report["scenarios"] if isinstance(r, Mapping) and r.get("id") == name]
    if len(rows) != 1:
        return None
    row = rows[0]
    for item in (report, row):
        if (item.get("acceptance_scope") != scope or item.get("result") != "INTEGRATION_PASS"
                or item.get("executed") is not True
                or any(item.get(k) is not False for k in ("release_pass", "production_pass", "production_go"))):
            return None
    job, obs = row.get("jarvis"), row.get("independent_observation")
    if not isinstance(job, Mapping) or not isinstance(obs, Mapping):
        return None
    life, incident = job.get("lifecycle"), job.get("incident")
    if not isinstance(life, Mapping) or not isinstance(incident, Mapping):
        return None
    if any(x.get("fabricated") is not False for x in (life, incident, job)):
        return None
    if any(x.get("physical_writes") is not False for x in (row, job, life)):
        return None
    if any(x.get("verified") is not recovered or x.get("rolled_back") is not (not recovered)
           for x in (job, life, incident)):
        return None
    detection = row.get("detection_snapshot")
    if not isinstance(detection, Mapping) or detection.get("healthy") is not False:
        return None
    if not all((
        row.get("expect_recovery") is recovered,
        job.get("production_go") is False,
        job.get("ok") is recovered, life.get("ok") is recovered,
        incident.get("fingerprint") == f"{name}:http-b",
        obs.get("acceptance_scope") == "isolated_lab", obs.get("production_go") is False,
        row.get("recovery_based_on_command_success") is False,
        job.get("command_ok_is_not_recovery") is True,
        job.get("detected") is True,
        life.get("authority") == "none", life.get("execution_authorization") is False,
        life.get("memory_persisted") is True,
        life.get("terminal_status") == ("completed" if recovered else "rolled_back"),
        incident.get("status") == ("resolved" if recovered else "rolled_back"),
        incident.get("scenario") == name, incident.get("subject") == "http-b",
        obs.get("source") == "http_observe", obs.get("observed_by") == "independent_observer",
        obs.get("used_remediator_exit_code") is False, obs.get("healthy") is recovered,
        obs.get("url") == "http://http-b:8080/observe",
    )):
        return None
    # The observer emits either a transport error or a response, never both.
    if "error" in obs:
        if recovered or obs["error"] != "URLError" or "http_status" in obs or "body" in obs:
            return None
    else:
        body = obs.get("body")
        if (not isinstance(body, Mapping) or body.get("service_id") != "http-b"
                or body.get("acceptance_scope") != "isolated_lab"
                or body.get("production_go") is not False
                or body.get("healthy") is not recovered
                or obs.get("http_status") != (200 if recovered else 503)):
            return None
    if not all(isinstance(v, str) and v for v in (
        life.get("run_id"), incident.get("id"), incident.get("fingerprint"), job.get("observation_id")
    )):
        return None
    return dict(incident_id=incident["id"], fingerprint=incident["fingerprint"],
                run_id=life["run_id"], observation_id=job["observation_id"],
                status=incident["status"], verified=recovered, rolled_back=not recovered)


def persist_recovery(path, evidence):
    """Read the incident and its exact verified outcome back through a fresh store."""
    key = evidence["incident_id"]
    fp = evidence["fingerprint"]
    ids = (evidence["run_id"], evidence["observation_id"])
    if evidence["verified"] is not True or evidence["rolled_back"] is not False:
        return False
    store = SqliteMemoryStore(path)
    service = MemoryIntelligenceService(store)
    if store.get_incident(key) is None:
        service.remember_incident(incident_id=key, fingerprint=fp, status="resolved",
                                  summary="Isolated recovery of http-b", evidence_ids=ids)
    saved = SqliteMemoryStore(path).get_incident(key)
    if not saved or saved.status != "resolved" or saved.fingerprint != fp or tuple(saved.evidence_ids) != ids:
        return False
    def matching():
        return [r for r in SqliteMemoryStore(path).list_remediations(fp)
                if tuple(r.evidence_ids) == ids and r.strategy_id == "lab-http-b"]
    if not matching():
        service.record_remediation_outcome(fingerprint=fp, strategy_id="lab-http-b",
                                           outcome="success", evidence_ids=ids)
    rows = matching()
    return len(rows) == 1 and rows[0].outcome == "success"
