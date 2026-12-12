"""Conservative bounded retention for audit projections; never delete active claims."""
import sqlite3
import time
import math
import json
import hashlib
from contextlib import closing


def compact_audit_projections(database, *, before, now=None, limit=500):
    now = time.time() if now is None else now
    if type(before) not in (int,float) or not math.isfinite(before) or not 0 < before <= now-30*86400:
        raise ValueError("Retention requires at least thirty days")
    if type(limit) is not int or not 1 <= limit <= 5000:
        raise ValueError("Invalid retention batch size")
    counts = {}
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS audit_projection_archive (
            source TEXT NOT NULL, digest TEXT NOT NULL, archived REAL NOT NULL,
            payload TEXT NOT NULL, PRIMARY KEY(source,digest))""")
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        # Never compact when current incident state cannot be established.
        if "resolver_cases" not in tables:
            return counts
        specs = (
            ("diagnostic_workflow_latest", "json_extract(p.result,'$.incident_id')", "json_extract(p.result,'$.generation')"),
            ("recovery_eligibility_scoped", "p.incident_id", "p.generation"),
        )
        for table, ident, generation in specs:
            if table not in tables:
                continue
            rows = db.execute(
                f"""SELECT p.rowid,p.* FROM {table} p
                WHERE p.observed<? AND EXISTS (
                    SELECT 1 FROM resolver_cases c
                    WHERE c.id={ident} AND c.generation={generation}
                    AND c.phase='resolved' AND c.operation IS NULL)
                ORDER BY p.observed LIMIT ?""",(before,limit)).fetchall()
            count = 0
            for row in rows:
                payload = json.dumps(row[1:],separators=(",",":"),allow_nan=False)
                digest = hashlib.sha256(payload.encode()).hexdigest()
                db.execute("INSERT OR IGNORE INTO audit_projection_archive VALUES (?,?,?,?)",(table,digest,now,payload))
                count += db.execute(f"DELETE FROM {table} WHERE rowid=?",(row[0],)).rowcount
            counts[table]=count
        # AI job IDs are durable idempotency keys; retain them, compact only terminal result bodies.
        if "ai_compute_scheduler_jobs" in tables:
            rows = db.execute("""SELECT control_plane,job_id,state,result FROM ai_compute_scheduler_jobs
                WHERE updated<? AND state IN ('completed','failed','withdrawn') AND result IS NOT NULL
                AND token IS NULL AND lease_until IS NULL LIMIT ?""",(before,limit)).fetchall()
            count=0
            for row in rows:
                payload=json.dumps(row,separators=(",",":"),allow_nan=False)
                digest=hashlib.sha256(payload.encode()).hexdigest()
                db.execute("INSERT OR IGNORE INTO audit_projection_archive VALUES (?,?,?,?)",("ai_compute_scheduler_jobs",digest,now,payload))
                count+=db.execute("UPDATE ai_compute_scheduler_jobs SET result=NULL WHERE control_plane=? AND job_id=? AND state=?",(row[0],row[1],row[2])).rowcount
            counts["ai_compute_scheduler_jobs"]=count
        # Coordination history and claims remain intact until an external verified archive exists.
    return counts
