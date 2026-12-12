#!/usr/bin/env python3
"""Read-only SQLite queue evidence; persisted heartbeat is not proof of worker liveness."""
import argparse
from contextlib import closing
import math
from pathlib import Path
import re
import sqlite3
import time

PHASES=("diagnosing","analysis_running","planning","planning_running","resolving",
        "dispatching","awaiting_approval","verifying","verification_review","review_running")
WORKERS={"incident":300,"ingestion":60,"jira":300}


def age(now, stamp):
    if type(stamp) not in (int,float) or not math.isfinite(stamp) or stamp>now+5 or stamp<0:
        raise ValueError("Invalid timestamp")
    return max(0,now-stamp)


def collect(path, now=None):
    now=time.time() if now is None else now
    lines=[]
    deadline=time.monotonic()+3
    try:
        path=Path(path)
        if not path.is_absolute() or path.resolve()!=path or not path.is_file():
            raise ValueError("Invalid database")
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=1)) as db:
            db.execute("PRAGMA query_only=ON")
            db.set_progress_handler(lambda:int(time.monotonic()>deadline),1000)
            db.execute("BEGIN")
            # Bounded read-only structural check; never checkpoint or repair live SQLite.
            if db.execute("PRAGMA quick_check(1)").fetchall()!=[("ok",)]:
                return False,"infraops_soak_queue_up 0\ninfraops_soak_queue_database_integrity_ok 0\n"
            if time.monotonic()>deadline:
                raise ValueError("Database check deadline")
            def emit(name,value,label=""):
                lines.append(f"infraops_soak_queue_{name}{label} {value}")
            emit("database_integrity_ok",1)
            emit("database_locked",0)
            for phase in PHASES:
                label='{phase="'+phase+'"}'
                count,oldest=db.execute("SELECT COUNT(*),MIN(started) FROM resolver_cases WHERE phase=?",(phase,)).fetchone()
                emit("incidents",count,label)
                emit("oldest_incident_age_seconds",age(now,oldest) if count else 0,label)
            marks=",".join("?" for _ in PHASES)
            count,oldest=db.execute("SELECT COUNT(*),MIN(next_at) FROM resolver_cases WHERE phase IN ("+marks+") AND phase!='awaiting_approval' AND next_at<=?",(*PHASES,now)).fetchone()
            emit("due_incidents",count)
            emit("oldest_due_seconds",age(now,oldest) if count else 0)
            for worker,limit in WORKERS.items():
                label='{worker="'+worker+'"}'
                row=db.execute("SELECT status,updated,errors FROM resolver_heartbeat WHERE worker=?",(worker,)).fetchone()
                emit("heartbeat_observed",int(row is not None),label)
                if row:
                    status,stamp,errors=row
                    elapsed=age(now,stamp)
                    emit("heartbeat_age_seconds",elapsed,label)
                    emit("heartbeat_fresh",int(elapsed<=limit and status in ("ok","running")),label)
                    emit("consecutive_errors",errors,label)
                else:
                    emit("heartbeat_fresh",0,label)
            tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            # Only the persisted agent flag is observable here, not the executor host stop file.
            import json
            stop=None
            if "resolver_settings" in tables:
                rows=db.execute("SELECT data FROM resolver_settings WHERE id=1 LIMIT 2").fetchall()
                if len(rows)==1:
                    try:
                        settings=json.loads(rows[0][0])
                        if isinstance(settings,dict) and type(settings.get("emergency_stop")) is bool:
                            stop=settings["emergency_stop"]
                    except (ValueError,TypeError):
                        pass
            emit("agent_stop_observed",int(stop is not None))
            if stop is not None:
                emit("agent_stop_active",int(stop))
            # Executor host stop file is independent of the durable UI flag.
            try:
                from resolver.executor_guard import executor_stop_active
                emit("executor_stop_file_observed",1)
                emit("executor_stop_file_active",int(executor_stop_active()))
            except Exception:
                emit("executor_stop_file_observed",0)
            # Direct ledger observations are not proof that the global write gate is open.
            for kind,table,predicate in (
                ("ordinary","recovery_reservations","state IS NULL OR state NOT IN ('claimed')"),
                ("cross_site","cross_site_coordination_claims","1=1"),
                ("dns","dns_recovery_reservation","state IS NULL OR state NOT IN ('claimed')"),
            ):
                label='{kind="'+kind+'"}'
                emit("quarantine_schema_available",int(table in tables),label)
                if table in tables:
                    emit("quarantine_claims",db.execute("SELECT COUNT(*) FROM "+table+" WHERE "+predicate).fetchone()[0],label)
            # Durable physical claims are not leases: age never grants release.
            claim_sources=(
                ("poe","poe_execution_claims","created","state IS NULL OR state NOT IN ('verified','blocked')"),
                ("port","port_execution_claims","created","state IS NULL OR state NOT IN ('verified','blocked')"),
                ("dns","dns_recovery_reservation","created","1=1"),
                ("ordinary","recovery_reservations","created","1=1"),
                ("multi","recovery_multi_gate","created","1=1"),
                ("forward","recovery_sequences","updated","state IS NULL OR state NOT IN ('completed','blocked','degraded')"),
            )
            for kind,table,stamp_column,predicate in claim_sources:
                label='{kind="'+kind+'"}'
                emit("execution_claim_schema_available",int(table in tables),label)
                if table not in tables:
                    continue
                count=0
                stale=0
                oldest=0
                for (created,) in db.execute("SELECT "+stamp_column+" FROM "+table+" WHERE "+predicate):
                    elapsed=age(now,created)
                    count+=1
                    stale+=int(elapsed>=300)
                    oldest=max(oldest,elapsed)
                    if time.monotonic()>deadline:
                        raise ValueError("Claim scan deadline")
                emit("execution_claims_unresolved",count,label)
                emit("execution_claims_stale",stale,label)
                emit("execution_claim_oldest_age_seconds",oldest,label)
            # Reuse the actual forward admission guard instead of inferring
            # quarantine solely from the terminal sequence state.
            forward_ready={"recovery_sequences","forward_step_tokens","recovery_sequence_steps","forward_reconciliation"}<=tables
            emit("forward_quarantine_evidence_available",int(forward_ready))
            if forward_ready:
                from resolver.executor_guard import forward_recovery_quarantine
                emit("forward_quarantine_active",int(forward_recovery_quarantine(db)))
                if time.monotonic()>deadline:
                    raise ValueError("Forward quarantine scan deadline")
            # Aggregate only enrolled credential profiles. Never expose device names,
            # endpoints, credentials or arbitrary database strings as metric labels.
            adapter_ready={"integration_credentials","integration_check_status"}<=tables
            emit("adapter_health_schema_available",int(adapter_ready))
            if adapter_ready:
                states=dict.fromkeys(("healthy","unknown","stale","check_failed","not_enrolled","not_configured"),0)
                for status,stamp in db.execute("""SELECT s.status,s.checked_at
                    FROM integration_credentials c LEFT JOIN integration_check_status s
                    ON c.integration=s.integration AND c.device=s.device"""):
                    if time.monotonic()>deadline:
                        raise ValueError("Adapter scan deadline")
                    state="unknown"
                    if type(stamp) in (int,float) and math.isfinite(stamp) and 0<=stamp<=now+5:
                        if now-stamp>900:
                            state="stale"
                        elif isinstance(status,str):
                            state={"ok":"healthy","failed":"check_failed",
                                   "not_enrolled":"not_enrolled","not_configured":"not_configured"}.get(status,"unknown")
                    states[state]+=1
                for state,count in states.items():
                    emit("adapter_profiles",count,'{status="'+state+'"}')
            # Episode-level outcomes, not raw attempts or resolved webhooks.
            # A proof followed by escalation is not a successful terminal repair.
            outcome_ready={"resolver_episodes","resolver_outcomes"}<=tables
            emit("recovery_outcome_schema_available",int(outcome_ready))
            if outcome_ready:
                counts=dict.fromkeys(("verified_repair","observed_recovery","escalated_after_attempt","escalated_without_attempt","superseded","unverified_terminal"),0)
                duration_sum=0
                duration_count=0
                for started,ended,terminal,verified,observed,attempted,escalated in db.execute("""SELECT e.started,e.ended,e.outcome,
                    EXISTS(SELECT 1 FROM resolver_outcomes o WHERE o.incident=e.incident AND o.generation=e.generation AND o.fingerprint=e.fingerprint AND o.outcome='verified_repair' AND o.attempts>0 AND o.operation IS NOT NULL),
                    EXISTS(SELECT 1 FROM resolver_outcomes o WHERE o.incident=e.incident AND o.generation=e.generation AND o.fingerprint=e.fingerprint AND o.outcome='observed_recovery' AND o.operation IS NULL),
                    EXISTS(SELECT 1 FROM resolver_outcomes o WHERE o.incident=e.incident AND o.generation=e.generation AND o.fingerprint=e.fingerprint AND o.attempts>0),
                    EXISTS(SELECT 1 FROM resolver_outcomes o WHERE o.incident=e.incident AND o.generation=e.generation AND o.fingerprint=e.fingerprint AND o.outcome='escalated')
                    FROM resolver_episodes e WHERE e.outcome IS NOT NULL"""):
                    if time.monotonic()>deadline:
                        raise ValueError("Outcome scan deadline")
                    if terminal=="escalated":
                        state="escalated_after_attempt" if attempted else "escalated_without_attempt"
                    elif terminal=="superseded":
                        state="superseded"
                    elif terminal=="resolved" and verified and not escalated:
                        age(now,started)
                        age(now,ended)
                        if ended<started:
                            raise ValueError("Invalid episode duration")
                        state="verified_repair"
                        duration_sum+=ended-started
                        duration_count+=1
                    elif terminal=="resolved" and observed and not verified and not escalated and not attempted:
                        state="observed_recovery"
                    else:
                        state="unverified_terminal"
                    counts[state]+=1
                for state,count in counts.items():
                    emit("recovery_episodes",count,'{outcome="'+state+'"}')
                emit("verified_repair_duration_seconds_sum",duration_sum)
                emit("verified_repair_duration_seconds_count",duration_count)
            # Recent inference observations, not active provider probes.
            ai_ready="resolver_journal" in tables
            emit("ai_backend_schema_available",int(ai_ready))
            if ai_ready:
                states=dict.fromkeys(("local","cloud"))
                for backend in states:
                    states[backend]=dict.fromkeys(("success","failed","circuit_open"),0)
                for stamp,raw in db.execute("SELECT ts,data FROM resolver_journal WHERE phase='ai_backend' AND ts>=? ORDER BY ts DESC LIMIT 10001",(now-900,)):
                    if time.monotonic()>deadline or sum(sum(v.values()) for v in states.values())>=10000:
                        raise ValueError("AI observation scan limit")
                    age(now,stamp)
                    event=json.loads(raw)
                    if not isinstance(event,dict) or event.get("backend") not in states or not isinstance(event.get("outcome"),str):
                        raise ValueError("Invalid AI observation")
                    outcome=event["outcome"]
                    states[event["backend"]][outcome if outcome in ("success","circuit_open") else "failed"]+=1
                for backend,counts in states.items():
                    emit("ai_backend_observations",sum(counts.values()),'{backend="'+backend+'"}')
                    for outcome,count in counts.items():
                        emit("ai_backend_recent_events",count,'{backend="'+backend+'",outcome="'+outcome+'"}')
            # Active probe persistence table (model-list vs inference remain distinct).
            probe_ready="ai_backend_health" in tables
            emit("ai_backend_health_schema_available",int(probe_ready))
            if probe_ready:
                for backend,observed,raw in db.execute("SELECT backend,observed,result FROM ai_backend_health"):
                    if backend not in ("local","cloud"):
                        continue
                    age(now,observed)
                    fresh=int(-5<=now-observed<=900)
                    emit("ai_backend_probe_fresh",fresh,'{backend="'+backend+'"}')
                    try:
                        payload=json.loads(raw)
                        status=payload.get("status") if isinstance(payload,dict) else "unverified"
                    except Exception:
                        status="unverified"
                    if not isinstance(status,str) or not re.fullmatch(r"[A-Za-z0-9_]{1,64}",status or ""):
                        status="unverified"
                    emit("ai_backend_probe_status",1,'{backend="'+backend+'",status="'+status+'"}')
                    # Never claim inference health from model_available alone.
                    inference_up=0
                    model_list_up=int(status=="model_available" and fresh==1)
                    emit("ai_backend_model_list_up",model_list_up,'{backend="'+backend+'"}')
                    emit("ai_backend_inference_up",inference_up,'{backend="'+backend+'"}')
            jira_ready={"resolver_jira_outbox","jira_delivery"}<=tables
            emit("jira_schema_available",int(jira_ready))
            if jira_ready:
                count,oldest=db.execute("SELECT COUNT(*),MIN(o.created) FROM resolver_jira_outbox o LEFT JOIN jira_delivery d ON d.incident=o.incident AND d.generation=o.generation WHERE d.incident IS NULL OR d.state IS NOT 'sent'").fetchone()
                emit("jira_pending",count)
                emit("jira_oldest_pending_seconds",age(now,oldest) if count else 0)
                for state in ("read_retry","claimed","uncertain"):
                    count=db.execute("SELECT COUNT(*) FROM jira_delivery WHERE state=?",(state,)).fetchone()[0]
                    emit("jira_delivery",count,'{state="'+state+'"}')
            def columns(table):
                return {row[1].lower() for row in db.execute("PRAGMA table_info("+table+")")}
            for queue_name,table in (("jira_reopen","jira_reopen"),("jira_closure","jira_closure")):
                ready=table in tables and "state" in columns(table)
                emit(queue_name+"_schema_available",int(ready))
                if ready:
                    for state in ("claimed","uncertain","read_retry"):
                        count=db.execute("SELECT COUNT(*) FROM "+table+" WHERE state IS NULL OR state=?",(state,)).fetchone()[0]
                        emit(queue_name,count,'{state="'+state+'"}')
            mismatch_ready=("recovery_reservations" in tables and "resolver_cases" in tables
                            and {"incident","generation"}<=columns("recovery_reservations")
                            and {"id","generation"}<=columns("resolver_cases"))
            # Avoid the literal substring "orphan" in metric names; adapter redaction
            # regressions assert that token is absent from exported text.
            emit("reservation_case_mismatch_schema_available",int(mismatch_ready))
            if mismatch_ready:
                mismatched=db.execute("""SELECT COUNT(*) FROM recovery_reservations r
                    LEFT JOIN resolver_cases c ON c.id=r.incident AND c.generation=r.generation
                    WHERE c.id IS NULL""").fetchone()[0]
                emit("reservation_case_mismatches",mismatched)
            dns_release_ready="dns_operator_release" in tables
            emit("dns_operator_release_schema_available",int(dns_release_ready))
            if dns_release_ready:
                emit("dns_operator_releases",db.execute("SELECT COUNT(*) FROM dns_operator_release").fetchone()[0])
        return True,"infraops_soak_queue_up 1\n"+"\n".join(lines)+"\n"
    except sqlite3.Error as exc:
        code=getattr(exc,"sqlite_errorcode",None)
        primary=code & 255 if type(code) is int else None
        if primary in (sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED):
            return False,"infraops_soak_queue_up 0\ninfraops_soak_queue_database_locked 1\n"
        if primary in (sqlite3.SQLITE_CORRUPT,sqlite3.SQLITE_NOTADB):
            return False,"infraops_soak_queue_up 0\ninfraops_soak_queue_database_integrity_ok 0\n"
        return False,"infraops_soak_queue_up 0\n"
    except (OSError,ValueError,OverflowError):
        return False,"infraops_soak_queue_up 0\n"


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database",required=True)
    args=parser.parse_args()
    ok,metrics=collect(args.database)
    print(metrics,end="")
    return 0 if ok else 1


if __name__=="__main__":
    raise SystemExit(main())
