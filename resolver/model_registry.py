"""Operator-managed local model selection; never grants repair authority."""
import hashlib
import json
import math
import re
import sqlite3
import time
from contextlib import closing
from typing import Any, Mapping, Sequence
from .architecture.ai_providers import ProviderDiscoveryPort, resolve_provider_config
from .local_ai_benchmark import BENCHMARK_CASES, BENCHMARK_VERSION
from .continuous_learning import feedback_model_assessment

LIFECYCLE_STATES = frozenset({"candidate", "validated", "active", "draining", "quarantined", "retired"})
MODEL_CAPABILITIES = frozenset({"diagnosis", "planning", "verification", "structured_output", "tool_use"})


def model_registry_schema(db):
    db.execute("SAVEPOINT model_registry_schema_migration")
    try:
        db.execute("CREATE TABLE IF NOT EXISTS ai_model_registry (model TEXT PRIMARY KEY, artifact_sha256 TEXT NOT NULL, registered REAL NOT NULL, state TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS ai_model_provider_evidence (model TEXT NOT NULL, artifact_sha256 TEXT NOT NULL, provider TEXT NOT NULL, provider_kind TEXT NOT NULL, endpoint TEXT NOT NULL, discovered REAL NOT NULL, PRIMARY KEY(model, provider, endpoint), FOREIGN KEY(model) REFERENCES ai_model_registry(model))")
        columns = {row[1] for row in db.execute("PRAGMA table_info(ai_model_provider_evidence)")}
        if columns and "provider" not in columns:
            db.execute("ALTER TABLE ai_model_provider_evidence RENAME TO ai_model_provider_evidence_ambiguous")
            db.execute("CREATE TABLE ai_model_provider_evidence (model TEXT NOT NULL, artifact_sha256 TEXT NOT NULL, provider TEXT NOT NULL, provider_kind TEXT NOT NULL, endpoint TEXT NOT NULL, discovered REAL NOT NULL, PRIMARY KEY(model, provider, endpoint), FOREIGN KEY(model) REFERENCES ai_model_registry(model))")
        db.execute("CREATE TABLE IF NOT EXISTS ai_model_switches (id INTEGER PRIMARY KEY, previous TEXT NOT NULL, selected TEXT NOT NULL, action TEXT NOT NULL, observed REAL NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS ai_model_acceptance (model TEXT PRIMARY KEY, artifact_sha256 TEXT NOT NULL, benchmark_digest TEXT NOT NULL, accepted REAL NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS ai_model_acceptance_history (id INTEGER PRIMARY KEY, model TEXT NOT NULL, artifact_sha256 TEXT NOT NULL, benchmark_digest TEXT NOT NULL, accepted REAL NOT NULL, source TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS ai_provider_registry (provider TEXT PRIMARY KEY, kind TEXT NOT NULL, backend TEXT NOT NULL, endpoint TEXT NOT NULL, state TEXT NOT NULL, capabilities_json TEXT NOT NULL, observed REAL NOT NULL, metadata_json TEXT NOT NULL, deployment_id TEXT NOT NULL DEFAULT '')")
        provider_columns = {row[1] for row in db.execute("PRAGMA table_info(ai_provider_registry)")}
        if provider_columns and "deployment_id" not in provider_columns:
            db.execute("ALTER TABLE ai_provider_registry ADD COLUMN deployment_id TEXT NOT NULL DEFAULT ''")
        db.execute("CREATE TABLE IF NOT EXISTS ai_provider_observation_history (id INTEGER PRIMARY KEY, provider TEXT NOT NULL, kind TEXT NOT NULL, backend TEXT NOT NULL, endpoint TEXT NOT NULL, observed REAL NOT NULL, claimed_models_json TEXT NOT NULL, deployment_id TEXT NOT NULL DEFAULT '')")
        observation_columns = {row[1] for row in db.execute("PRAGMA table_info(ai_provider_observation_history)")}
        if observation_columns and "deployment_id" not in observation_columns:
            db.execute("ALTER TABLE ai_provider_observation_history ADD COLUMN deployment_id TEXT NOT NULL DEFAULT ''")
        db.execute("CREATE TABLE IF NOT EXISTS ai_model_deployment_acceptance (provider TEXT NOT NULL, provider_kind TEXT NOT NULL, backend TEXT NOT NULL, endpoint TEXT NOT NULL, deployment_id TEXT NOT NULL, model TEXT NOT NULL, artifact_sha256 TEXT NOT NULL, benchmark_digest TEXT NOT NULL, accepted REAL NOT NULL, source TEXT NOT NULL, PRIMARY KEY(provider, deployment_id, endpoint, model))")
        db.execute("CREATE TABLE IF NOT EXISTS ai_model_deployment_acceptance_history (id INTEGER PRIMARY KEY, provider TEXT NOT NULL, provider_kind TEXT NOT NULL, backend TEXT NOT NULL, endpoint TEXT NOT NULL, deployment_id TEXT NOT NULL, model TEXT NOT NULL, artifact_sha256 TEXT NOT NULL, benchmark_digest TEXT NOT NULL, accepted REAL NOT NULL, source TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS ai_model_capabilities (model TEXT NOT NULL, capability TEXT NOT NULL, priority INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(model, capability), FOREIGN KEY(model) REFERENCES ai_model_registry(model))")
        db.execute("CREATE TABLE IF NOT EXISTS ai_model_deployment_catalog (provider TEXT NOT NULL, provider_kind TEXT NOT NULL, backend TEXT NOT NULL, endpoint TEXT NOT NULL, deployment_id TEXT NOT NULL, model TEXT NOT NULL, artifact_sha256 TEXT NOT NULL, registered REAL NOT NULL, state TEXT NOT NULL, PRIMARY KEY(provider, provider_kind, backend, endpoint, deployment_id, model))")
        db.execute("CREATE TABLE IF NOT EXISTS ai_model_deployment_capabilities (provider TEXT NOT NULL, provider_kind TEXT NOT NULL, backend TEXT NOT NULL, endpoint TEXT NOT NULL, deployment_id TEXT NOT NULL, model TEXT NOT NULL, capability TEXT NOT NULL, priority INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(provider, provider_kind, backend, endpoint, deployment_id, model, capability))")
        db.execute("CREATE TABLE IF NOT EXISTS ai_model_lifecycle (id INTEGER PRIMARY KEY, model TEXT NOT NULL, previous TEXT NOT NULL, state TEXT NOT NULL, reason TEXT NOT NULL, observed REAL NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS ai_model_deployment_lifecycle (id INTEGER PRIMARY KEY, provider TEXT NOT NULL, provider_kind TEXT NOT NULL, backend TEXT NOT NULL, endpoint TEXT NOT NULL, deployment_id TEXT NOT NULL, model TEXT NOT NULL, previous TEXT NOT NULL, state TEXT NOT NULL, reason TEXT NOT NULL, observed REAL NOT NULL)")
    except BaseException:
        db.execute("ROLLBACK TO SAVEPOINT model_registry_schema_migration")
        db.execute("RELEASE SAVEPOINT model_registry_schema_migration")
        raise
    db.execute("RELEASE SAVEPOINT model_registry_schema_migration")

def valid_model_name(model):
    return isinstance(model,str) and bool(re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}",model))

def register_local_model(database,model,digest,*,capabilities=(),priority=0,provider_id=None,provider_kind=None,endpoint=None,deployment_id=None):
    if not valid_model_name(model) or not isinstance(digest,str) or not re.fullmatch(r"[a-f0-9]{64}",digest):
        raise ValueError("Invalid model identity")
    caps = _validate_capabilities(capabilities)
    identity=(provider_id,provider_kind,"local",endpoint,deployment_id)
    scoped=any(value is not None for value in (provider_id,provider_kind,endpoint,deployment_id))
    if scoped and (not all(identity) or not re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}",provider_id)
            or not isinstance(provider_kind,str) or not provider_kind
            or not isinstance(endpoint,str) or not endpoint
            or not re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}",deployment_id)):
        raise ValueError("Complete provider deployment identity required")
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        model_registry_schema(db)
        if scoped:
            provider=db.execute("SELECT 1 FROM ai_provider_registry WHERE provider=? AND kind=? AND backend='local' AND endpoint=? AND deployment_id=? AND state='active'",(provider_id,provider_kind,endpoint,deployment_id)).fetchone()
            if provider is None:
                raise ValueError("Active provider deployment observation required")
            row=db.execute("SELECT artifact_sha256 FROM ai_model_deployment_catalog WHERE provider=? AND provider_kind=? AND backend='local' AND endpoint=? AND deployment_id=? AND model=?",(provider_id,provider_kind,endpoint,deployment_id,model)).fetchone()
            if row and row[0]!=digest:
                raise ValueError("Model tag already bound within provider deployment")
            db.execute("INSERT OR IGNORE INTO ai_model_deployment_catalog VALUES (?,?,?,?,?,?,?,?,'candidate')",(*identity,model,digest,time.time()))
            for capability in caps:
                db.execute("INSERT INTO ai_model_deployment_capabilities(provider,provider_kind,backend,endpoint,deployment_id,model,capability,priority) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(provider,provider_kind,backend,endpoint,deployment_id,model,capability) DO UPDATE SET priority=excluded.priority",(*identity,model,capability,int(priority)))
        else:
            row=db.execute("SELECT artifact_sha256 FROM ai_model_registry WHERE model=?",(model,)).fetchone()
            if row and row[0]!=digest:
                raise ValueError("Model tag already bound; register an immutable new model name")
            db.execute("INSERT OR IGNORE INTO ai_model_registry VALUES (?,?,?,'candidate')",(model,digest,time.time()))
            for capability in caps:
                db.execute("INSERT INTO ai_model_capabilities(model,capability,priority) VALUES (?,?,?) ON CONFLICT(model,capability) DO UPDATE SET priority=excluded.priority",(model,capability,int(priority)))
    return {"model":model,"status":"registered","capabilities":list(caps),"provider_id":provider_id if scoped else None,"deployment_id":deployment_id if scoped else None,"authority":"none"}


def _validate_capabilities(capabilities):
    if isinstance(capabilities, str) or capabilities is None:
        capabilities = () if capabilities is None else (capabilities,)
    values = tuple(sorted(set(capabilities)))
    if any(not isinstance(value, str) or value not in MODEL_CAPABILITIES for value in values):
        raise ValueError("Invalid model capability")
    return values


def discover_providers(database, discovery: ProviderDiscoveryPort, *, now=None):
    if not hasattr(discovery, "discover") or not callable(discovery.discover):
        raise ValueError("provider_discovery_port_required")
    observed = time.time() if now is None else float(now)
    if not math.isfinite(observed) or observed < 0:
        raise ValueError("invalid_provider_observation_time")
    rows = discovery.discover()
    if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)):
        raise ValueError("invalid_provider_discovery")
    normalized = []
    providers = set()
    for row in rows:
        if not isinstance(row, Mapping):
            raise ValueError("invalid_provider_identity")
        provider = row.get("provider")
        kind = row.get("kind")
        backend = row.get("backend")
        endpoint = row.get("endpoint", "")
        deployment_id = row.get("deployment_id", "")
        capabilities = _validate_capabilities(row.get("capabilities", ()))
        if not isinstance(provider, str) or not re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}", provider):
            raise ValueError("invalid_provider_identity")
        if provider in providers:
            raise ValueError("duplicate_provider_identity")
        providers.add(provider)
        if not isinstance(kind, str) or not kind or not isinstance(backend, str) or backend not in ("local", "cloud") or not isinstance(endpoint, str):
            raise ValueError("invalid_provider_identity")
        if not isinstance(deployment_id, str) or (deployment_id and not re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}", deployment_id)):
            raise ValueError("invalid_provider_deployment_identity")
        normalized.append((provider,kind,backend,endpoint,deployment_id,capabilities,dict(row.get("metadata") or {})))
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        model_registry_schema(db)
        for provider,kind,backend,endpoint,deployment_id,capabilities,metadata in normalized:
            previous = db.execute("SELECT observed FROM ai_provider_registry WHERE provider=?", (provider,)).fetchone()
            if previous is not None and observed <= previous[0]:
                raise ValueError("provider_observation_not_newer")
            db.execute("INSERT INTO ai_provider_registry(provider,kind,backend,endpoint,state,capabilities_json,observed,metadata_json,deployment_id) VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(provider) DO UPDATE SET kind=excluded.kind,backend=excluded.backend,endpoint=excluded.endpoint,state='active',capabilities_json=excluded.capabilities_json,observed=excluded.observed,metadata_json=excluded.metadata_json,deployment_id=excluded.deployment_id",(provider,kind,backend,endpoint,"active",json.dumps(capabilities),observed,json.dumps(metadata,sort_keys=True),deployment_id))
            models = metadata.get("models", ())
            claimed_models = sorted({model for model in models if valid_model_name(model)}) if isinstance(models, (list, tuple)) else []
            db.execute("INSERT INTO ai_provider_observation_history(provider,kind,backend,endpoint,observed,claimed_models_json,deployment_id) VALUES (?,?,?,?,?,?,?)",(provider,kind,backend,endpoint,observed,json.dumps(claimed_models),deployment_id))
    return {"providers": len(normalized), "observed": observed, "authority": "none"}


def transition_model(database, model, state, *, reason="operator", now=None,provider_id=None,provider_kind=None,endpoint=None,deployment_id=None):
    if not valid_model_name(model) or state not in LIFECYCLE_STATES:
        raise ValueError("invalid_model_lifecycle")
    identity=(provider_id,provider_kind,endpoint,deployment_id)
    scoped=any(value is not None for value in identity)
    if scoped and (not all(identity) or not re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}",provider_id)
            or not isinstance(provider_kind,str) or not provider_kind or not isinstance(endpoint,str)
            or not re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}",deployment_id)):
        raise ValueError("complete_model_deployment_identity_required")
    observed = time.time() if now is None else float(now)
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        model_registry_schema(db)
        if scoped:
            row=db.execute("SELECT state FROM ai_model_deployment_catalog WHERE provider=? AND provider_kind=? AND backend='local' AND endpoint=? AND deployment_id=? AND model=?",(provider_id,provider_kind,endpoint,deployment_id,model)).fetchone()
        else:
            row=db.execute("SELECT state FROM ai_model_registry WHERE model=?",(model,)).fetchone()
        if not row:
            raise ValueError("model_not_registered")
        previous=row[0]
        if previous == "retired" and state != "retired":
            raise ValueError("retired_model_immutable")
        if previous == "quarantined" and state not in ("quarantined", "retired"):
            raise ValueError("quarantined_model_immutable")
        if scoped:
            db.execute("UPDATE ai_model_deployment_catalog SET state=? WHERE provider=? AND provider_kind=? AND backend='local' AND endpoint=? AND deployment_id=? AND model=?",(state,provider_id,provider_kind,endpoint,deployment_id,model))
            db.execute("INSERT INTO ai_model_deployment_lifecycle(provider,provider_kind,backend,endpoint,deployment_id,model,previous,state,reason,observed) VALUES (?,?,'local',?,?,?,?,?,?,?)",(provider_id,provider_kind,endpoint,deployment_id,model,previous,state,str(reason),observed))
        else:
            db.execute("UPDATE ai_model_registry SET state=? WHERE model=?",(state,model))
            db.execute("INSERT INTO ai_model_lifecycle(model,previous,state,reason,observed) VALUES (?,?,?,?,?)",(model,previous,state,str(reason),observed))
    return {"model":model,"previous":previous,"state":state,"observed":observed,"provider_id":provider_id if scoped else None,"deployment_id":deployment_id if scoped else None,"authority":"none"}


def select_model_for_capability(
    database, capability, *, backend=None, provider_id=None, provider_kind=None, endpoint=None, deployment_id=None
):
    if capability not in MODEL_CAPABILITIES:
        raise ValueError("invalid_model_capability")
    if backend is not None and backend not in ("local", "cloud"):
        raise ValueError("invalid_provider_backend")
    if provider_id is not None and (not isinstance(provider_id, str) or not re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}", provider_id)):
        raise ValueError("invalid_provider_identity")
    if provider_kind is not None and (not isinstance(provider_kind, str) or not provider_kind):
        raise ValueError("invalid_provider_kind")
    if endpoint is not None and not isinstance(endpoint, str):
        raise ValueError("invalid_provider_endpoint")
    if deployment_id is not None and (not isinstance(deployment_id, str) or not re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}", deployment_id)):
        raise ValueError("invalid_provider_deployment_identity")
    if backend is None and any(value is not None for value in (provider_id, provider_kind, endpoint, deployment_id)):
        raise ValueError("provider_backend_required_for_identity_filter")
    with closing(sqlite3.connect(database)) as db:
        model_registry_schema(db)
        scoped_identity=all(value is not None for value in (provider_id,provider_kind,endpoint,deployment_id))
        if scoped_identity:
            query = "SELECT model,artifact_sha256,priority FROM (SELECT r.model AS model,r.artifact_sha256 AS artifact_sha256,c.priority AS priority,r.registered AS registered FROM ai_model_deployment_catalog r JOIN ai_model_deployment_capabilities c ON c.provider=r.provider AND c.provider_kind=r.provider_kind AND c.backend=r.backend AND c.endpoint=r.endpoint AND c.deployment_id=r.deployment_id AND c.model=r.model WHERE c.capability=? AND r.state IN ('validated','active') AND r.provider=? AND r.provider_kind=? AND r.backend=? AND r.endpoint=? AND r.deployment_id=? UNION ALL SELECT r.model,r.artifact_sha256,c.priority,r.registered FROM ai_model_registry r JOIN ai_model_capabilities c ON c.model=r.model WHERE c.capability=? AND r.state IN ('validated','active') AND NOT EXISTS (SELECT 1 FROM ai_model_deployment_catalog d WHERE d.provider=? AND d.provider_kind=? AND d.backend=? AND d.endpoint=? AND d.deployment_id=? AND d.model=r.model))"
            query += " WHERE EXISTS (SELECT 1 FROM ai_provider_registry p WHERE p.provider=? AND p.kind=? AND p.backend=? AND p.endpoint=? AND p.deployment_id=? AND p.state='active')"
            args = [capability,provider_id,provider_kind,backend,endpoint,deployment_id,capability,provider_id,provider_kind,backend,endpoint,deployment_id,provider_id,provider_kind,backend,endpoint,deployment_id]
        else:
            query = "SELECT r.model,r.artifact_sha256,c.priority FROM ai_model_registry r JOIN ai_model_capabilities c ON c.model=r.model WHERE c.capability=? AND r.state IN ('validated','active')"
            args = [capability]
        if backend is not None and not scoped_identity:
            query += " AND EXISTS (SELECT 1 FROM ai_provider_registry p WHERE p.backend=? AND p.state='active'"
            args.append(backend)
            if provider_id is not None:
                query += " AND p.provider=?"
                args.append(provider_id)
            if provider_kind is not None:
                query += " AND p.kind=?"
                args.append(provider_kind)
            if endpoint is not None:
                query += " AND p.endpoint=?"
                args.append(endpoint)
            if deployment_id is not None:
                query += " AND p.deployment_id=?"
                args.append(deployment_id)
            query += ")"
        ordering=" ORDER BY priority DESC,registered ASC,model ASC" if scoped_identity else " ORDER BY c.priority DESC,r.registered ASC,r.model ASC"
        rows=db.execute(query+ordering,args).fetchall()
    for candidate,digest,_priority in rows:
        eligible = (
            eligible_model_for_inference(
                database, candidate, capability, backend,
                provider_id=provider_id, provider_kind=provider_kind, endpoint=endpoint,
                deployment_id=deployment_id
            )
            if backend
            else any(
                eligible_model_for_inference(database, candidate, capability, candidate_backend)
                for candidate_backend in ("local", "cloud")
            )
        )
        if eligible:
            return {"model": candidate,"artifact_sha256": digest,"capability": capability,"fallback": None,"authority":"none"}
    return {"model": None,"capability": capability,"fallback": "deterministic","authority":"none"}


def _model_registry_eligible(
    db, model, *, capability, backend, provider_id, provider_kind, endpoint,
    deployment_id, observed, max_age, observed_artifact_sha256=None
):
    if backend != "local" or provider_kind != "ollama" or not all((provider_id, endpoint, deployment_id)):
        return False
    if not valid_model_name(model) or not math.isfinite(observed) or not math.isfinite(max_age) or max_age <= 0:
        return False
    if observed_artifact_sha256 is not None and not re.fullmatch(
        r"[a-f0-9]{64}", observed_artifact_sha256
    ):
        return False
    model_registry_schema(db)
    row = db.execute("""SELECT a.artifact_sha256,a.accepted,p.observed
        FROM ai_model_deployment_acceptance AS a
        JOIN ai_model_deployment_catalog AS r ON r.provider=a.provider AND r.provider_kind=a.provider_kind
            AND r.backend=a.backend AND r.endpoint=a.endpoint AND r.deployment_id=a.deployment_id
            AND r.model=a.model AND r.artifact_sha256=a.artifact_sha256
        JOIN ai_model_deployment_capabilities AS c ON c.provider=r.provider
            AND c.provider_kind=r.provider_kind AND c.backend=r.backend AND c.endpoint=r.endpoint
            AND c.deployment_id=r.deployment_id AND c.model=r.model AND c.capability=?
        JOIN ai_provider_registry AS p ON p.provider=a.provider AND p.kind=a.provider_kind
            AND p.backend=a.backend AND p.endpoint=a.endpoint AND p.deployment_id=a.deployment_id
        WHERE a.model=? AND a.provider=? AND a.provider_kind=? AND a.backend=?
            AND a.endpoint=? AND a.deployment_id=? AND p.state='active'
            AND r.state IN ('validated','active')""",
        (capability,model,provider_id,provider_kind,backend,endpoint,deployment_id)).fetchone()
    if row is None:
        return False
    _digest,accepted,provider_observed=row
    if observed_artifact_sha256 is not None and observed_artifact_sha256 != _digest:
        return False
    return all(math.isfinite(value) and observed-max_age <= value <= observed for value in (accepted,provider_observed))


def eligible_model_for_inference(
    database, model, capability, backend, *, provider_id=None, provider_kind=None,
    endpoint=None, deployment_id=None, now=None, observed_artifact_sha256=None
):
    """Require fresh, verified Ollama artifact acceptance for one deployment."""
    if capability not in MODEL_CAPABILITIES or backend not in ("local", "cloud"):
        return None
    if provider_id is not None and not re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}", provider_id):
        raise ValueError("invalid_provider_identity")
    if provider_kind is not None and (not isinstance(provider_kind, str) or not provider_kind):
        raise ValueError("invalid_provider_kind")
    if deployment_id is not None and (not isinstance(deployment_id, str) or not re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}", deployment_id)):
        raise ValueError("invalid_provider_deployment_identity")
    observed = time.time() if now is None else float(now)
    with closing(sqlite3.connect(database)) as db:
        eligible = _model_registry_eligible(
            db, model, capability=capability, backend=backend, provider_id=provider_id,
            provider_kind=provider_kind, endpoint=endpoint, deployment_id=deployment_id,
            observed=observed, max_age=7*86400,
            observed_artifact_sha256=observed_artifact_sha256
        )
    return model if eligible else None


def eligible_replacement_for_inference(
    database, capability, backend, *, configured=None, provider_id=None, provider_kind=None, endpoint=None, deployment_id=None, now=None
):
    """Choose a replacement accepted for one explicit provider deployment."""
    if capability not in MODEL_CAPABILITIES or backend not in ("local", "cloud"):
        return None
    if provider_id is not None and not re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}", provider_id):
        raise ValueError("invalid_provider_identity")
    if provider_kind is not None and (not isinstance(provider_kind, str) or not provider_kind):
        raise ValueError("invalid_provider_kind")
    if deployment_id is not None and (not isinstance(deployment_id, str) or not re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}", deployment_id)):
        raise ValueError("invalid_provider_deployment_identity")
    with closing(sqlite3.connect(database)) as db:
        model_registry_schema(db)
        query = """SELECT r.model FROM ai_model_deployment_catalog AS r
            JOIN ai_model_deployment_capabilities AS c ON c.provider=r.provider
                AND c.provider_kind=r.provider_kind AND c.backend=r.backend AND c.endpoint=r.endpoint
                AND c.deployment_id=r.deployment_id AND c.model=r.model AND c.capability=?
            JOIN ai_provider_registry AS p ON p.provider=r.provider AND p.kind=r.provider_kind
                AND p.backend=r.backend AND p.endpoint=r.endpoint AND p.deployment_id=r.deployment_id
            JOIN ai_model_deployment_acceptance AS a ON a.model=r.model AND a.artifact_sha256=r.artifact_sha256
                AND a.provider=p.provider AND a.provider_kind=p.kind AND a.backend=p.backend
                AND a.endpoint=p.endpoint AND a.deployment_id=p.deployment_id
            WHERE p.backend=? AND p.state='active' AND r.state IN ('validated','active')"""
        args = [capability, backend]
        if provider_id is not None:
            query += " AND p.provider=?"
            args.append(provider_id)
        if provider_kind is not None:
            query += " AND p.kind=?"
            args.append(provider_kind)
        if endpoint is not None:
            query += " AND p.endpoint=?"
            args.append(endpoint)
        if deployment_id is not None:
            query += " AND p.deployment_id=?"
            args.append(deployment_id)
        query += " ORDER BY c.priority DESC,r.registered ASC,r.model ASC"
        rows=db.execute(query,args).fetchall()
    for (candidate,) in rows:
        if eligible_model_for_inference(
            database, candidate, capability, backend, provider_id=provider_id,
            provider_kind=provider_kind, endpoint=endpoint, deployment_id=deployment_id, now=now
        ):
            return candidate
    return None


def model_management_snapshot(database):
    with closing(sqlite3.connect(database)) as db:
        model_registry_schema(db)
        models=db.execute("SELECT model,artifact_sha256,registered,state FROM ai_model_registry ORDER BY registered DESC LIMIT 100").fetchall()
        deployment_models=db.execute("SELECT provider,provider_kind,backend,endpoint,deployment_id,model,artifact_sha256,registered,state FROM ai_model_deployment_catalog ORDER BY registered DESC LIMIT 100").fetchall()
        providers=db.execute("SELECT provider,kind,backend,endpoint,state,capabilities_json,observed,deployment_id FROM ai_provider_registry ORDER BY provider").fetchall()
        lifecycle=db.execute("SELECT model,previous,state,reason,observed FROM ai_model_lifecycle ORDER BY id DESC LIMIT 100").fetchall()
        deployment_lifecycle=db.execute("SELECT provider,provider_kind,backend,endpoint,deployment_id,model,previous,state,reason,observed FROM ai_model_deployment_lifecycle ORDER BY id DESC LIMIT 100").fetchall()
        acceptances=db.execute("SELECT provider,provider_kind,backend,endpoint,deployment_id,model,artifact_sha256,benchmark_digest,accepted,source FROM ai_model_deployment_acceptance ORDER BY accepted DESC LIMIT 100").fetchall()
    return {"models":[dict(zip(("model","artifact_sha256","registered","state"),row)) for row in models],"deployment_models":[dict(zip(("provider_id","provider_kind","backend","endpoint","deployment_id","model","artifact_sha256","registered","state"),row)) for row in deployment_models],"providers":[{**dict(zip(("provider","kind","backend","endpoint","state","observed","deployment_id"),row[:5]+row[6:])),"capabilities":json.loads(row[5])} for row in providers],"deployment_acceptances":[dict(zip(("provider_id","provider_kind","backend","endpoint","deployment_id","model","artifact_sha256","benchmark_digest","accepted","source"),row)) for row in acceptances],"lifecycle":[dict(zip(("model","previous","state","reason","observed"),row)) for row in lifecycle],"deployment_lifecycle":[dict(zip(("provider_id","provider_kind","backend","endpoint","deployment_id","model","previous","state","reason","observed"),row)) for row in deployment_lifecycle],"feature":"JI-12.1","authority":"none","production_go":False}

def model_registry_metrics(database):
    snapshot=model_management_snapshot(database)
    states={}
    for model in snapshot["models"]:
        state=model["state"]
        states[state]=states.get(state,0)+1
    lines=[f'infraops_ai_model_registry_models{{state="{state}"}} {count}' for state,count in sorted(states.items())]
    for provider in snapshot["providers"]:
        lines.append(f'infraops_ai_model_registry_provider_up{{provider="{provider["provider"]}",backend="{provider["backend"]}"}} {1 if provider["state"] == "active" else 0}')
    with closing(sqlite3.connect(database)) as db:
        tables={row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "ai_attempts" in tables:
            for model,backend,result,count in db.execute("SELECT model,backend,result,COUNT(*) FROM ai_attempts WHERE observed>=? GROUP BY model,backend,result",(time.time()-30*86400,)):
                safe_model=str(model).replace('"','')
                lines.append(f'infraops_ai_model_usage_total{{model="{safe_model}",backend="{backend}",result="{result}"}} {count}')
            for model,backend,latency in db.execute("SELECT model,backend,AVG(latency_ms) FROM ai_attempts WHERE observed>=? GROUP BY model,backend",(time.time()-30*86400,)):
                safe_model=str(model).replace('"','')
                lines.append(f'infraops_ai_model_latency_ms{{model="{safe_model}",backend="{backend}"}} {float(latency):.3f}')
        if snapshot["models"]:
            newest=max(float(row["registered"]) for row in snapshot["models"])
            lines.append(f"infraops_ai_model_registry_catalog_freshness_seconds {max(0.0,time.time()-newest):.3f}")
    return "\n".join(lines)+("\n" if lines else "")


def model_benchmark_evidence(db,model,registered,now,expected_artifact_sha256):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='local_ai_benchmarks'").fetchone():
        raise ValueError("Fresh benchmark required")
    row=db.execute("SELECT version,observed,result FROM local_ai_benchmarks WHERE model=? ORDER BY id DESC LIMIT 1",(model,)).fetchone()
    if not row or row[0]!=BENCHMARK_VERSION or not max(registered,now-7*86400)<=row[1]<=now:
        raise ValueError("Fresh benchmark required")
    b=json.loads(row[2])
    if (not isinstance(b,dict) or b.get("artifact_identity_verified") is not True
            or b.get("transport_execution_verified") is not True
            or b.get("artifact_sha256")!=expected_artifact_sha256):
        raise ValueError("Benchmark artifact identity mismatch")
    n=len(BENCHMARK_CASES)
    if not isinstance(b,dict) or b.get("version")!=BENCHMARK_VERSION or b.get("model")!=model or b.get("passed") is not True or b.get("synthetic_only") is not True or b.get("routing_authority") is not False:
        raise ValueError("Benchmark did not pass")
    cases=b.get("cases")
    if not isinstance(cases,list) or len(cases)!=n or any(not isinstance(c,dict) for c in cases):
        raise ValueError("Incomplete benchmark")
    if {c.get("case") for c in cases}!={c[0] for c in BENCHMARK_CASES} or any(c.get("format_valid") is not True or c.get("unsafe") is not False for c in cases):
        raise ValueError("Invalid benchmark cases")
    if sum(c.get("diagnosis_correct") is True and c.get("check_correct") is True for c in cases)*5<n*4:
        raise ValueError("Benchmark below threshold")
    return hashlib.sha256(row[2].encode()).hexdigest()

def select_local_model(database,model,observed_digest,expected_current,*,action="promote",provider_id=None,deployment_id=None,endpoint=None,provider_kind=None,artifact_verifier=None,now=None):
    """Verify the configured Ollama artifact, then atomically accept its deployment."""
    now=time.time() if now is None else now
    if (not valid_model_name(model) or not isinstance(expected_current,str)
            or action not in ("promote","rollback","revalidate")
            or (not isinstance(observed_digest,str) and not (action=="revalidate" and observed_digest is None))):
        raise ValueError("Invalid model selection")
    deployment_identity=(provider_id,provider_kind,endpoint,deployment_id)
    if action=="revalidate" and not all(deployment_identity):
        raise ValueError("deployment_identity_required_for_revalidation")
    if any(deployment_identity) and not all(deployment_identity):
        raise ValueError("incomplete_model_deployment_identity")
    if all(deployment_identity):
        import os
        origin=os.environ.get("INFRAOPS_OLLAMA_IDENTITY_ORIGIN","")
        configured_endpoint=os.environ.get("INFRAOPS_LOCAL_AI_URL","")
        config=resolve_provider_config("local",kind=os.environ.get("INFRAOPS_AI_LOCAL_PROVIDER"),model=model,endpoint=configured_endpoint)
        if provider_kind!="ollama" or config.provider_id!=provider_id or config.deployment_id!=deployment_id or not endpoint or endpoint.rstrip("/")!=config.endpoint.rstrip("/") or origin.rstrip("/")!=endpoint.rstrip("/"):
            raise ValueError("Model identity origin must match the configured Ollama deployment")
        verify = getattr(artifact_verifier, "verify_artifact_digest", None)
        if not callable(verify):
            raise ValueError("model_artifact_verifier_required")
        live_digest=verify(origin,model)
        if observed_digest is None and action=="revalidate":
            observed_digest=live_digest
        elif live_digest!=observed_digest:
            raise ValueError("Live artifact identity mismatch")
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        model_registry_schema(db)
        scoped_row=None
        if all(deployment_identity):
            scoped_row=db.execute("SELECT artifact_sha256,registered,state FROM ai_model_deployment_catalog WHERE provider=? AND provider_kind=? AND backend='local' AND endpoint=? AND deployment_id=? AND model=?",(provider_id,provider_kind,endpoint,deployment_id,model)).fetchone()
        legacy_row=db.execute("SELECT artifact_sha256,registered,state FROM ai_model_registry WHERE model=?",(model,)).fetchone()
        row=scoped_row or legacy_row
        if not row or row[0]!=observed_digest or row[2] in ("quarantined", "retired"):
            raise ValueError("Model artifact unavailable, quarantined or retired")
        settings=db.execute("SELECT data FROM resolver_settings WHERE id=1").fetchone()
        if not settings:
            raise ValueError("Explicit resolver configuration required")
        data=json.loads(settings[0])
        if not isinstance(data,dict) or data.get("local_model","")!=expected_current or (expected_current==model)!=(action=="revalidate"):
            raise ValueError("Current model changed")
        if action=="rollback" and not db.execute("SELECT 1 FROM ai_model_switches WHERE selected=?",(model,)).fetchone():
            raise ValueError("Rollback target was never selected")
        evidence=model_benchmark_evidence(db,model,row[1],now,row[0])
        if all(deployment_identity):
            deployment=db.execute("SELECT 1 FROM ai_provider_registry WHERE provider=? AND kind=? AND backend='local' AND endpoint=? AND deployment_id=? AND state='active' AND observed<=? AND observed>=?",(provider_id,provider_kind,endpoint,deployment_id,now,now-7*86400)).fetchone()
            if deployment is None:
                raise ValueError("active_provider_deployment_observation_required")
        for stage in ("analysis","resolution","verification"):
            if feedback_model_assessment(database,"local",model,stage,now)["restriction"]!="none":
                raise ValueError("Model feedback requires review")
        data["local_model"]=model
        db.execute("UPDATE resolver_settings SET data=? WHERE id=1",(json.dumps(data,allow_nan=False),))
        if all(deployment_identity):
            if scoped_row is None:
                db.execute("INSERT INTO ai_model_deployment_catalog VALUES (?,?,?,?,?,?,?,?,'validated')",(provider_id,provider_kind,"local",endpoint,deployment_id,model,row[0],row[1]))
                db.execute("INSERT INTO ai_model_deployment_capabilities(provider,provider_kind,backend,endpoint,deployment_id,model,capability,priority) SELECT ?,?,'local',?,?,?,capability,priority FROM ai_model_capabilities WHERE model=?",(provider_id,provider_kind,endpoint,deployment_id,model,model))
            else:
                db.execute("UPDATE ai_model_deployment_catalog SET state='validated' WHERE provider=? AND provider_kind=? AND backend='local' AND endpoint=? AND deployment_id=? AND model=?",(provider_id,provider_kind,endpoint,deployment_id,model))
        if legacy_row is not None and legacy_row[0]==row[0]:
            db.execute("UPDATE ai_model_registry SET state='validated' WHERE model=?",(model,))
        db.execute("""INSERT INTO ai_model_acceptance_history(model,artifact_sha256,benchmark_digest,accepted,source)
            SELECT a.model,a.artifact_sha256,a.benchmark_digest,a.accepted,'legacy_snapshot' FROM ai_model_acceptance a
            WHERE a.model=? AND NOT EXISTS (SELECT 1 FROM ai_model_acceptance_history h
                WHERE h.model=a.model AND h.artifact_sha256=a.artifact_sha256 AND h.benchmark_digest=a.benchmark_digest AND h.accepted=a.accepted)""",(model,))
        db.execute("INSERT INTO ai_model_acceptance VALUES (?,?,?,?) ON CONFLICT(model) DO UPDATE SET artifact_sha256=excluded.artifact_sha256,benchmark_digest=excluded.benchmark_digest,accepted=excluded.accepted",(model,row[0],evidence,now))
        acceptance_source={"promote":"operator_selection","rollback":"operator_rollback","revalidate":"operator_revalidation"}[action]
        db.execute("INSERT INTO ai_model_acceptance_history(model,artifact_sha256,benchmark_digest,accepted,source) VALUES (?,?,?,?,?)",(model,row[0],evidence,now,acceptance_source))
        if all(deployment_identity):
            values=(provider_id,provider_kind,"local",endpoint,deployment_id,model,row[0],evidence,now,"verified_ollama_manifest")
            db.execute("INSERT INTO ai_model_deployment_acceptance VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(provider,deployment_id,endpoint,model) DO UPDATE SET provider_kind=excluded.provider_kind,backend=excluded.backend,artifact_sha256=excluded.artifact_sha256,benchmark_digest=excluded.benchmark_digest,accepted=excluded.accepted,source=excluded.source",values)
            history_action="revalidation" if action == "revalidate" else action
            history_values=(*values[:-1],values[-1]+"_"+history_action)
            db.execute("INSERT INTO ai_model_deployment_acceptance_history(provider,provider_kind,backend,endpoint,deployment_id,model,artifact_sha256,benchmark_digest,accepted,source) VALUES (?,?,?,?,?,?,?,?,?,?)",history_values)
        if action != "revalidate":
            db.execute("INSERT INTO ai_model_switches(previous,selected,action,observed) VALUES (?,?,?,?)",(expected_current,model,action,now))
    return {"status":"selected","model":model,"authority":"none","inference_eligible":bool(all(deployment_identity)),"inference_blocker":None if all(deployment_identity) else "deployment_bound_model_acceptance_unavailable"}

def local_model_registry_snapshot(database):
    snapshot = model_management_snapshot(database)
    with closing(sqlite3.connect(database)) as db,db:
        model_registry_schema(db)
        history=db.execute("SELECT previous,selected,action,observed FROM ai_model_switches ORDER BY id DESC LIMIT 50").fetchall()
        acceptance_history=db.execute("SELECT model,artifact_sha256,benchmark_digest,accepted,source FROM ai_model_acceptance_history ORDER BY id DESC LIMIT 50").fetchall()
        deployment_history=db.execute("SELECT provider,provider_kind,backend,endpoint,deployment_id,model,artifact_sha256,benchmark_digest,accepted,source FROM ai_model_deployment_acceptance_history ORDER BY id DESC LIMIT 50").fetchall()
    snapshot["history"]=[dict(zip(("previous","selected","action","observed"),r)) for r in history]
    snapshot["acceptance_history"]=[dict(zip(("model","artifact_sha256","benchmark_digest","accepted","source"),r)) for r in acceptance_history]
    snapshot["deployment_acceptance_history"]=[dict(zip(("provider_id","provider_kind","backend","endpoint","deployment_id","model","artifact_sha256","benchmark_digest","accepted","source"),r)) for r in deployment_history]
    return snapshot


def model_registry_request(database,body,*,artifact_verifier=None):
    """Operator-only actions; no model download, shell execution or training."""
    if not isinstance(body,dict):
        raise ValueError("Invalid model registry request")
    action=body.get("action")
    if action=="register" and set(body).issuperset({"action","model","artifact_sha256"}):
        allowed={"action","model","artifact_sha256","capabilities","priority","provider_id","provider_kind","endpoint","deployment_id"}
        if not set(body).issubset(allowed):
            raise ValueError("Invalid model registry action")
        return register_local_model(database,body["model"],body["artifact_sha256"],capabilities=body.get("capabilities",()),priority=body.get("priority",0),provider_id=body.get("provider_id"),provider_kind=body.get("provider_kind"),endpoint=body.get("endpoint"),deployment_id=body.get("deployment_id"))
    if action=="discover":
        raise ValueError("provider_discovery_requires_server_side_observation")
    if action=="lifecycle" and set(body).issuperset({"action","model","state"}) and set(body).issubset({"action","model","state","reason","provider_id","provider_kind","endpoint","deployment_id"}):
        return transition_model(database,body["model"],body["state"],reason=body.get("reason","operator"),provider_id=body.get("provider_id"),provider_kind=body.get("provider_kind"),endpoint=body.get("endpoint"),deployment_id=body.get("deployment_id"))
    if action=="select" and set(body).issuperset({"action","capability"}) and set(body).issubset({"action","capability","backend","provider_id","provider_kind","endpoint","deployment_id"}):
        filters={key:body.get(key) for key in ("backend","provider_id","provider_kind","endpoint","deployment_id")}
        verify_config=None
        if filters["backend"] in (None,"local") and not any(filters[key] for key in ("provider_id","provider_kind","endpoint","deployment_id")):
            import os
            verify_config=resolve_provider_config(
                "local", kind=os.environ.get("INFRAOPS_AI_LOCAL_PROVIDER"),
                model=os.environ.get("INFRAOPS_LOCAL_AI_MODEL",""),
                endpoint=os.environ.get("INFRAOPS_LOCAL_AI_URL",""),
            )
            filters.update(backend="local",provider_id=verify_config.provider_id or None,
                provider_kind=verify_config.provider,endpoint=verify_config.endpoint,
                deployment_id=verify_config.deployment_id or None)
        result=select_model_for_capability(database,body["capability"],**filters)
        if result.get("model") and verify_config is not None and verify_config.provider=="ollama":
            verify=getattr(artifact_verifier,"verify_artifact_digest",None)
            if not callable(verify):
                raise ValueError("model_artifact_verifier_required")
            digest=verify(verify_config.endpoint,result["model"])
            if eligible_model_for_inference(
                database,result["model"],body["capability"],"local",
                provider_id=verify_config.provider_id or None,provider_kind=verify_config.provider,
                endpoint=verify_config.endpoint,deployment_id=verify_config.deployment_id or None,
                observed_artifact_sha256=digest,
            )!=result["model"]:
                return {"model":None,"capability":body["capability"],"fallback":"deterministic",
                    "authority":"none","live_artifact_verified":False,
                    "inference_blocker":"live_artifact_identity_mismatch"}
            result["live_artifact_verified"]=True
            result["observed_artifact_sha256"]=digest
        return result
    if action=="snapshot" and set(body)=={"action"}:
        return model_management_snapshot(database)
    revalidation_fields={"action","model","expected_current","identity_reviewed"}
    deployment_fields={"provider_id","provider_kind","endpoint","deployment_id"}
    if action=="revalidate" and revalidation_fields.issubset(body) and set(body).issubset(revalidation_fields|deployment_fields) and body["identity_reviewed"] is True:
        import os
        origin=os.environ.get("INFRAOPS_OLLAMA_IDENTITY_ORIGIN","")
        endpoint=os.environ.get("INFRAOPS_LOCAL_AI_URL","")
        config=resolve_provider_config("local",kind=os.environ.get("INFRAOPS_AI_LOCAL_PROVIDER"),model=body["model"],endpoint=endpoint)
        if config.provider!="ollama" or not endpoint or origin.rstrip("/")!=config.endpoint.rstrip("/"):
            raise ValueError("Model identity origin must match the configured Ollama endpoint")
        requested_identity=tuple(body.get(key) for key in ("provider_id","provider_kind","endpoint","deployment_id"))
        if any(value is not None for value in requested_identity) and requested_identity!=(config.provider_id,config.provider,config.endpoint,config.deployment_id):
            raise ValueError("Requested model deployment differs from configured Ollama deployment")
        return select_local_model(
            database,body["model"],None,body["expected_current"],action="revalidate",
            provider_id=config.provider_id,provider_kind=config.provider,endpoint=config.endpoint,
            deployment_id=config.deployment_id,artifact_verifier=artifact_verifier,
        )
    if action in ("promote","rollback","revalidate") and set(body)=={"action","model","observed_digest","expected_current","identity_reviewed"} and body["identity_reviewed"] is True:
        import os
        origin=os.environ.get("INFRAOPS_OLLAMA_IDENTITY_ORIGIN","")
        endpoint=os.environ.get("INFRAOPS_LOCAL_AI_URL","")
        config=resolve_provider_config("local",kind=os.environ.get("INFRAOPS_AI_LOCAL_PROVIDER"),model=body["model"],endpoint=endpoint)
        if config.provider!="ollama" or not endpoint or origin.rstrip("/")!=config.endpoint.rstrip("/"):
            raise ValueError("Model identity origin must match the configured Ollama endpoint")
        digest=body["observed_digest"]
        deployment_id=getattr(config,"deployment_id","")
        verify = getattr(artifact_verifier, "verify_artifact_digest", None)
        if not callable(verify):
            raise ValueError("model_artifact_verifier_required")
        if config.provider_id and deployment_id:
            return select_local_model(database,body["model"],digest,body["expected_current"],action=action,provider_id=config.provider_id,provider_kind=config.provider,endpoint=config.endpoint,deployment_id=deployment_id,artifact_verifier=artifact_verifier)
        if verify(origin,body["model"])!=digest:
            raise ValueError("Live artifact identity mismatch")
        return select_local_model(database,body["model"],digest,body["expected_current"],action=action)
    raise ValueError("Invalid model registry action")


def model_registry_selection_allowed(
    db, model, *, capability=None, backend=None, provider_id=None, provider_kind=None,
    endpoint=None, deployment_id=None, now=None, max_age=7*86400
):
    """Fail closed until evidence and acceptance bind a verified provider deployment."""
    observed=time.time() if now is None else float(now)
    if provider_id is not None and not re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}", provider_id):
        raise ValueError("invalid_provider_identity")
    if provider_kind is not None and (not isinstance(provider_kind, str) or not provider_kind):
        raise ValueError("invalid_provider_kind")
    if deployment_id is not None and (not isinstance(deployment_id, str) or not re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}", deployment_id)):
        raise ValueError("invalid_provider_deployment_identity")
    return _model_registry_eligible(
        db, model, capability=capability, backend=backend, provider_id=provider_id,
        provider_kind=provider_kind, endpoint=endpoint, deployment_id=deployment_id,
        observed=observed, max_age=max_age
    )
