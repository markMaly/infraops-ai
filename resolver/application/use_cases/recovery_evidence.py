"""Structured recovery experience layered on existing adaptive recovery memory."""
import json
import time
import uuid

from resolver.application.ports.workspace_store import workspace_port_ensure_schema as workspace_ensure_schema, workspace_port_sqlite as workspace_sqlite


def recovery_evidence_record(database, payload, now=None):
    workspace_ensure_schema(database)
    stamp = time.time() if now is None else now
    ident = payload.get("id") or uuid.uuid4().hex
    with workspace_sqlite(database) as db, db:
        db.execute(
            """INSERT OR REPLACE INTO recovery_experience(
                id,fingerprint,incident,generation,context,root_cause_evidence,selected_action,alternatives,
                decision_reasons,execution_result,verification_result,stability,recovery_seconds,user_feedback,
                jira_refs,recurrence,created
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                ident,
                payload.get("fingerprint"),
                payload.get("incident"),
                payload.get("generation"),
                json.dumps(payload.get("context") or {}),
                json.dumps(payload.get("root_cause_evidence") or []),
                payload.get("selected_action"),
                json.dumps(payload.get("alternatives") or []),
                json.dumps(payload.get("decision_reasons") or []),
                payload.get("execution_result"),
                payload.get("verification_result"),
                json.dumps(payload.get("stability") or {}),
                payload.get("recovery_seconds"),
                payload.get("user_feedback"),
                json.dumps(payload.get("jira_refs") or []),
                1 if payload.get("recurrence") else 0,
                stamp,
            ),
        )
    return {"id": ident, "persisted": True, "execution_authorized": False, "authority": "none"}


def recovery_evidence_lookup(database, fingerprint, *, now=None, max_age=90 * 86400):
    workspace_ensure_schema(database)
    stamp = time.time() if now is None else now
    rows = []
    with workspace_sqlite(database) as db:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "recovery_experience" in tables:
            for row in db.execute(
                "SELECT * FROM recovery_experience WHERE fingerprint=? ORDER BY created DESC LIMIT 20",
                (fingerprint,),
            ):
                age = stamp - float(row["created"] or stamp)
                rows.append({
                    "id": row["id"],
                    "selected_action": row["selected_action"],
                    "execution_result": row["execution_result"],
                    "verification_result": row["verification_result"],
                    "recovery_seconds": row["recovery_seconds"],
                    "recurrence": bool(row["recurrence"]),
                    "aged": age > max_age,
                    "jira_refs": json.loads(row["jira_refs"] or "[]"),
                    "execution_authorized": False,
                })
        adaptive = []
        if "adaptive_incident_memory" in tables:
            try:
                for row in db.execute(
                    "SELECT outcome_state, remediation, verification, recovery_seconds FROM adaptive_incident_memory WHERE fingerprint=? ORDER BY rowid DESC LIMIT 20",
                    (fingerprint,),
                ):
                    adaptive.append({
                        "outcome_state": row["outcome_state"] if not isinstance(row, tuple) else row[0],
                        "remediation": row["remediation"] if not isinstance(row, tuple) else row[1],
                        "verification": row["verification"] if not isinstance(row, tuple) else row[2],
                        "recovery_seconds": row["recovery_seconds"] if not isinstance(row, tuple) else row[3],
                    })
            except Exception:
                adaptive = []
    successes = sum(1 for row in rows if row.get("verification_result") == "VERIFIED_SUCCESS" and not row.get("aged"))
    failures = sum(1 for row in rows if row.get("verification_result") in ("VERIFIED_FAILURE", "RELAPSED") or row.get("execution_result") == "failed")
    successes += sum(1 for row in adaptive if row.get("outcome_state") == "VERIFIED_SUCCESS")
    failures += sum(1 for row in adaptive if row.get("outcome_state") in ("VERIFIED_FAILURE", "RELAPSED"))
    return {
        "fingerprint": fingerprint,
        "experience": rows,
        "adaptive_memory": adaptive,
        "historical_successes": successes,
        "historical_failures": failures,
        "comparable_incidents": successes + failures,
        "minimum_samples_met": (successes + failures) >= 2,
        "execution_authorized": False,
        "historical_success_authorizes_execution": False,
        "authority": "none",
    }


def recovery_evidence_stability_requirements():
    checkpoint_m5 = 300
    checkpoint_m30 = 1800
    if "adaptive_recovery_config" in globals():
        try:
            cfg = adaptive_recovery_config()
            checkpoint_m5 = int(cfg.get("checkpoint_m5") or 300)
            checkpoint_m30 = int(cfg.get("checkpoint_m30") or 1800)
        except Exception:
            pass
    return {
        "checkpoint_m5": checkpoint_m5,
        "checkpoint_m30": checkpoint_m30,
        "shortened": False,
        "production_defaults": checkpoint_m5 == 300 and checkpoint_m30 == 1800,
    }
