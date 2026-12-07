#!/usr/bin/env python3
"""Read-only SQLite queue evidence; persisted heartbeat is not proof of worker liveness."""
import argparse
from contextlib import closing
import math
from pathlib import Path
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
            def emit(name,value,label=""):
                lines.append(f"infraops_soak_queue_{name}{label} {value}")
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
            jira_ready={"resolver_jira_outbox","jira_delivery"}<=tables
            emit("jira_schema_available",int(jira_ready))
            if jira_ready:
                count,oldest=db.execute("SELECT COUNT(*),MIN(o.created) FROM resolver_jira_outbox o LEFT JOIN jira_delivery d ON d.incident=o.incident AND d.generation=o.generation WHERE d.incident IS NULL OR d.state IS NOT 'sent'").fetchone()
                emit("jira_pending",count)
                emit("jira_oldest_pending_seconds",age(now,oldest) if count else 0)
                for state in ("read_retry","claimed","uncertain"):
                    count=db.execute("SELECT COUNT(*) FROM jira_delivery WHERE state=?",(state,)).fetchone()[0]
                    emit("jira_delivery",count,'{state="'+state+'"}')
        return True,"infraops_soak_queue_up 1\n"+"\n".join(lines)+"\n"
    except (OSError,ValueError,sqlite3.Error,OverflowError):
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
