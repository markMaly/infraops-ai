"""Read-only incremental Jira knowledge synchronization and local indexing."""
import json
import os
import time

from resolver.application.use_cases.workspace_events import workspace_consume_pending, workspace_publish_event
from resolver.domain.workspace.untrusted_input import workspace_sanitize_external_text
from resolver.application.ports.workspace_store import workspace_port_ensure_schema as workspace_ensure_schema, workspace_port_sqlite as workspace_sqlite

JIRA_HISTORY_FIELDS = (
    "summary", "status", "resolution", "issuetype", "priority", "components",
    "labels", "created", "resolutiondate", "updated", "issuelinks", "parent",
)


def jira_history_flags(environ=None):
    env = os.environ if environ is None else environ
    enabled = env.get("INFRAOPS_JIRA_ENABLED") == "1"
    return {
        "enabled": enabled,
        "write_enabled": env.get("INFRAOPS_JIRA_WRITE_ENABLED") == "1",
        "descriptions": env.get("INFRAOPS_JIRA_READ_DETAILS") == "1" or env.get("INFRAOPS_JIRA_HISTORY_DESCRIPTIONS") == "1",
        "comments": env.get("INFRAOPS_JIRA_READ_DETAILS") == "1" or env.get("INFRAOPS_JIRA_HISTORY_COMMENTS") == "1",
        "read_only": True,
        "sync_enabled": enabled and env.get("INFRAOPS_JIRA_HISTORY_SYNC", "1") != "0",
    }


def _jira_ts(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        # Jira timestamps look like 2026-12-31T08:00:00.000+0000
        cleaned = value.replace("Z", "+00:00")
        if len(cleaned) >= 5 and cleaned[-5] in "+-" and cleaned[-3] != ":":
            cleaned = cleaned[:-2] + ":" + cleaned[-2:]
        from datetime import datetime
        parsed = datetime.fromisoformat(cleaned)
        return None if parsed.utcoffset() is None else parsed.timestamp()
    except (ValueError, OverflowError):
        return None


def jira_history_normalize_issue(issue, *, include_description=False, include_comments=False):
    if not isinstance(issue, dict):
        raise ValueError("invalid_issue")
    key = issue.get("key")
    if not isinstance(key, str) or "-" not in key:
        raise ValueError("invalid_issue_key")
    fields = issue.get("fields") if isinstance(issue.get("fields"), dict) else {}
    labels = [str(x) for x in (fields.get("labels") or []) if isinstance(x, str)][:32]
    components = []
    for item in fields.get("components") or []:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            components.append(item["name"][:64])
        elif isinstance(item, str):
            components.append(item[:64])
    summary = workspace_sanitize_external_text(fields.get("summary") or "", 240)
    description = None
    comments = None
    if include_description:
        raw = fields.get("description")
        if isinstance(raw, dict) and "text_from_document" in globals():
            raw = text_from_document(raw)
        elif isinstance(raw, dict):
            raw = json.dumps(raw)[:2000]
        description = workspace_sanitize_external_text(raw or "", 2000)
    if include_comments:
        comments = []
        for comment in (issue.get("comments") or fields.get("comment", {}).get("comments") or [])[:10]:
            body = comment.get("body") if isinstance(comment, dict) else comment
            if isinstance(body, dict) and "text_from_document" in globals():
                body = text_from_document(body, 1000)
            comments.append(workspace_sanitize_external_text(body or "", 1000))
    fingerprint = None
    for label in labels:
        if label.startswith("infraops-") and len(label) > 10:
            fingerprint = label
            break
    status = ((fields.get("status") or {}).get("name") if isinstance(fields.get("status"), dict) else fields.get("status")) or ""
    resolution = ((fields.get("resolution") or {}).get("name") if isinstance(fields.get("resolution"), dict) else fields.get("resolution"))
    issue_type = ((fields.get("issuetype") or {}).get("name") if isinstance(fields.get("issuetype"), dict) else fields.get("issuetype"))
    priority = ((fields.get("priority") or {}).get("name") if isinstance(fields.get("priority"), dict) else fields.get("priority"))
    service = None
    for label in labels + components:
        lowered = label.lower()
        if lowered in ("dns", "plex", "grafana", "docker", "qnap", "mikrotik", "starlink", "fibaro"):
            service = lowered
            break
    return {
        "issue_key": key,
        "summary": summary["text"],
        "status": str(status)[:64],
        "resolution": str(resolution)[:64] if resolution else None,
        "issue_type": str(issue_type)[:64] if issue_type else None,
        "priority": str(priority)[:32] if priority else None,
        "components": components,
        "labels": labels,
        "created": _jira_ts(fields.get("created")),
        "resolved": _jira_ts(fields.get("resolutiondate")),
        "updated": _jira_ts(fields.get("updated")),
        "fingerprint": fingerprint,
        "service": service,
        "environment": next((c for c in components if c.lower() in ("prod", "production", "lab", "staging")), None),
        "site": next((l[5:] for l in labels if l.startswith("site-")), None),
        "root_cause": None,
        "error_signature": next((l[4:] for l in labels if l.startswith("sig-")), None),
        "recovery_action": None,
        "outcome_state": "ticket_closed" if str(status).lower() in ("done", "closed", "resolved") else "open",
        "description": None if description is None else description["text"],
        "comments": comments,
        "untrusted": True,
        "contains_command_like_text": summary["contains_command_like_text"] or any(
            (c or {}).get("contains_command_like_text") for c in (comments or [])
        ) or bool(description and description.get("contains_command_like_text")),
        "ticket_closed_is_not_verified_recovery": True,
    }


def _jira_content_tuple(record, project, accessible, permission_scope):
    return (
        record["issue_key"], project, record.get("summary"), record.get("status"), record.get("resolution"),
        record.get("issue_type"), record.get("priority"), json.dumps(record.get("components") or []),
        json.dumps(record.get("labels") or []), record.get("created"), record.get("resolved"), record.get("updated"),
        record.get("fingerprint"), record.get("service"), record.get("environment"), record.get("site"),
        record.get("root_cause"), record.get("error_signature"), record.get("recovery_action"),
        record.get("outcome_state"), record.get("description"), json.dumps(record.get("comments") or []),
        1 if accessible else 0, permission_scope,
    )


def _jira_row_unchanged(row, record, accessible, permission_scope):
    if row is None:
        return False
    current = (
        row["summary"], row["status"], row["resolution"], row["issue_type"], row["priority"],
        row["components"], row["labels"], row["created"], row["resolved"], row["updated"],
        row["fingerprint"], row["service"], row["environment"], row["site"], row["root_cause"],
        row["error_signature"], row["recovery_action"], row["outcome_state"], row["description"],
        row["comments"], int(row["accessible"] or 0), row["permission_scope"],
    )
    incoming = (
        record.get("summary"), record.get("status"), record.get("resolution"), record.get("issue_type"),
        record.get("priority"), json.dumps(record.get("components") or []), json.dumps(record.get("labels") or []),
        record.get("created"), record.get("resolved"), record.get("updated"), record.get("fingerprint"),
        record.get("service"), record.get("environment"), record.get("site"), record.get("root_cause"),
        record.get("error_signature"), record.get("recovery_action"), record.get("outcome_state"),
        record.get("description"), json.dumps(record.get("comments") or []), 1 if accessible else 0, permission_scope,
    )
    return current == incoming


def jira_history_upsert(database, project, record, *, accessible=True, permission_scope="enrolled", now=None):
    return jira_history_upsert_batch(
        database, project, [record], accessible=accessible, permission_scope=permission_scope, now=now
    )["keys"][0]


def jira_history_upsert_batch(database, project, records, *, accessible=True, permission_scope="enrolled", now=None):
    workspace_ensure_schema(database)
    stamp = time.time() if now is None else now
    keys = [record["issue_key"] for record in records]
    existing = {}
    if keys:
        placeholders = ",".join("?" for _ in keys)
        with workspace_sqlite(database) as db:
            for row in db.execute("SELECT * FROM jira_history_issues WHERE issue_key IN (" + placeholders + ")", keys):
                existing[row["issue_key"]] = row
    changed = []
    unchanged = 0
    sql = """INSERT INTO jira_history_issues(
                issue_key,project,summary,status,resolution,issue_type,priority,components,labels,created,resolved,updated,
                fingerprint,service,environment,site,root_cause,error_signature,recovery_action,outcome_state,description,comments,
                accessible,permission_scope,indexed_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(issue_key) DO UPDATE SET
                summary=excluded.summary,status=excluded.status,resolution=excluded.resolution,issue_type=excluded.issue_type,
                priority=excluded.priority,components=excluded.components,labels=excluded.labels,created=excluded.created,
                resolved=excluded.resolved,updated=excluded.updated,fingerprint=excluded.fingerprint,service=excluded.service,
                environment=excluded.environment,site=excluded.site,root_cause=excluded.root_cause,
                error_signature=excluded.error_signature,recovery_action=excluded.recovery_action,outcome_state=excluded.outcome_state,
                description=excluded.description,comments=excluded.comments,accessible=excluded.accessible,
                permission_scope=excluded.permission_scope,indexed_at=excluded.indexed_at
            WHERE jira_history_issues.updated IS NULL OR
                (excluded.updated IS NOT NULL AND excluded.updated > jira_history_issues.updated) OR
                (excluded.updated IS NOT NULL AND jira_history_issues.updated IS NOT NULL AND excluded.updated = jira_history_issues.updated
                 AND excluded.status = jira_history_issues.status)
            """
    pending = []
    for record in records:
        row = existing.get(record["issue_key"])
        if _jira_row_unchanged(row, record, accessible, permission_scope):
            unchanged += 1
            continue
        pending.append(record)
    if pending:
        with workspace_sqlite(database) as db, db:
            db.execute("BEGIN IMMEDIATE")
            for record in pending:
                result = db.execute(sql, _jira_content_tuple(record, project, accessible, permission_scope) + (stamp,))
                if result.rowcount > 0:
                    changed.append(record)
    for record in changed:
        workspace_publish_event(
            database, "incident.history_indexed", record["issue_key"],
            {"project": project, "status": record.get("status"), "updated": record.get("updated")},
            now=stamp,
        )
    try:
        from resolver.application.ports.cache import cache_port_metric_add
        if unchanged:
            cache_port_metric_add("jira_unchanged_issues_total", unchanged)
    except Exception:
        pass
    return {"keys": keys, "changed": len(changed), "unchanged": unchanged}


def jira_history_mark_inaccessible(database, issue_key, now=None):
    workspace_ensure_schema(database)
    stamp = time.time() if now is None else now
    with workspace_sqlite(database) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            "UPDATE jira_history_issues SET accessible=0, indexed_at=? WHERE issue_key=?",
            (stamp, issue_key),
        )


def jira_history_revoke_project(database, project, now=None):
    workspace_ensure_schema(database)
    stamp = time.time() if now is None else now
    with workspace_sqlite(database) as db, db:
        db.execute("BEGIN IMMEDIATE")
        keys = [row["issue_key"] for row in db.execute("SELECT issue_key FROM jira_history_issues WHERE project=?", (project,))]
        db.execute("UPDATE jira_history_issues SET accessible=0, indexed_at=? WHERE project=?", (stamp, project))
    return keys


def jira_history_search_local(database, query=None, *, limit=20, include_inaccessible=False, environment=None, user_id=None):
    workspace_ensure_schema(database)
    limit = 20 if type(limit) is not int else max(1, min(limit, 50))
    sql = "SELECT * FROM jira_history_issues"
    args = []
    clauses = []
    if not include_inaccessible:
        clauses.append("accessible=1")
    if environment:
        clauses.append("(environment IS NULL OR environment=? OR environment='default')")
        args.append(environment)
    if isinstance(query, str) and query.strip():
        clauses.append("(issue_key LIKE ? OR summary LIKE ? OR service LIKE ? OR labels LIKE ? OR error_signature LIKE ?)")
        like = "%" + query.strip()[:80] + "%"
        args.extend([like, like, like, like, like])
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY COALESCE(updated,0) DESC LIMIT ?"
    args.append(limit)
    with workspace_sqlite(database) as db:
        rows = db.execute(sql, args).fetchall()
    issues = []
    for row in rows:
        issues.append({
            "issue_key": row["issue_key"],
            "summary": row["summary"],
            "status": row["status"],
            "resolution": row["resolution"],
            "service": row["service"],
            "environment": row["environment"],
            "outcome_state": row["outcome_state"],
            "ticket_closed_is_not_verified_recovery": True,
            "accessible": bool(row["accessible"]),
            "updated": row["updated"],
        })
    return issues


def jira_history_checkpoint(database, project):
    workspace_ensure_schema(database)
    with workspace_sqlite(database) as db:
        row = db.execute("SELECT * FROM jira_history_checkpoint WHERE project=?", (project,)).fetchone()
    if not row:
        return {"project": project, "freshness": "never_synced", "last_success": None, "last_error": None}
    age = None if row["last_success"] is None else time.time() - float(row["last_success"])
    freshness = "never_synced" if row["last_success"] is None else ("fresh" if age is not None and age <= 900 else "stale")
    if row["next_page_token"]:
        freshness = "incomplete"
    return {
        "project": project,
        "updated_after": row["updated_after"],
        "pending_updated_after": row["pending_updated_after"],
        "next_page_token": row["next_page_token"],
        "last_success": row["last_success"],
        "last_error": row["last_error"],
        "last_status": row["last_status"],
        "pages": row["pages"],
        "freshness": freshness,
        "age_seconds": age,
    }


def _checkpoint_write(database, project, **fields):
    workspace_ensure_schema(database)
    current = jira_history_checkpoint(database, project)
    merged = {
        "updated_after": fields.get("updated_after", current.get("updated_after")),
        "pending_updated_after": fields.get("pending_updated_after", current.get("pending_updated_after")),
        "next_page_token": fields.get("next_page_token", current.get("next_page_token")),
        "last_success": fields.get("last_success", current.get("last_success")),
        "last_error": fields.get("last_error", current.get("last_error")),
        "last_status": fields.get("last_status", current.get("last_status")),
        "pages": fields.get("pages", current.get("pages") or 0),
    }
    with workspace_sqlite(database) as db, db:
        db.execute(
            "INSERT INTO jira_history_checkpoint(project,updated_after,next_page_token,last_success,last_error,last_status,pages,pending_updated_after) "
            "VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(project) DO UPDATE SET updated_after=excluded.updated_after,"
            "next_page_token=excluded.next_page_token,last_success=excluded.last_success,last_error=excluded.last_error,"
            "last_status=excluded.last_status,pages=excluded.pages,pending_updated_after=excluded.pending_updated_after",
            (project, merged["updated_after"], merged["next_page_token"], merged["last_success"], merged["last_error"], merged["last_status"], merged["pages"], merged["pending_updated_after"]),
        )


def jira_history_sync(database, client, project, *, now=None, max_pages=3, sleeper=None):
    """Incremental read-only sync. Failures never block local incident processing."""
    flags = jira_history_flags()
    stamp = time.time() if now is None else now
    if not flags["sync_enabled"]:
        return {"ok": False, "reason": "jira_history_sync_disabled", "read_only": True, "local_resolving_blocked": False}
    if client is None:
        _checkpoint_write(database, project, last_error="jira_unavailable", last_status="unavailable")
        return {"ok": False, "reason": "jira_unavailable", "read_only": True, "local_resolving_blocked": False}
    workspace_ensure_schema(database)
    owner = "sync-" + str(stamp)
    with workspace_sqlite(database) as db, db:
        db.execute("BEGIN IMMEDIATE")
        lease = db.execute("SELECT owner,expires FROM jira_history_sync_leases WHERE project=?", (project,)).fetchone()
        if lease and float(lease["expires"]) > stamp:
            return {"ok": False, "reason": "sync_in_progress", "read_only": True, "local_resolving_blocked": False}
        db.execute(
            "INSERT INTO jira_history_sync_leases(project,owner,expires) VALUES (?,?,?) ON CONFLICT(project) DO UPDATE SET owner=excluded.owner,expires=excluded.expires",
            (project, owner, stamp + 60),
        )
    checkpoint = jira_history_checkpoint(database, project)
    token = checkpoint.get("next_page_token")
    latest = checkpoint.get("pending_updated_after") or checkpoint.get("updated_after")
    indexed = 0
    pages = 0
    try:
        while pages < max_pages:
            try:
                page = client.search_updated(project, updated_after=checkpoint.get("updated_after"), next_page_token=token, max_results=50)
            except RuntimeError as exc:
                if str(exc) == "jira_page_token_expired" or "jira_page_token_expired" in str(exc):
                    token = None
                    _checkpoint_write(database, project, next_page_token=None, last_status="token_expired", last_error="jira_page_token_expired")
                    page = client.search_updated(project, updated_after=checkpoint.get("updated_after"), next_page_token=None, max_results=50)
                else:
                    raise
            pages += 1
            issues = page.get("issues") if isinstance(page, dict) else None
            if not isinstance(issues, list):
                raise ValueError("invalid_jira_page")
            page_records = []
            for issue in issues:
                try:
                    record = jira_history_normalize_issue(
                        issue,
                        include_description=flags["descriptions"],
                        include_comments=flags["comments"],
                    )
                except ValueError:
                    continue
                page_records.append(record)
                indexed += 1
                updated = (issue.get("fields") or {}).get("updated")
                updated_ts = _jira_ts(updated)
                if updated_ts is None:
                    raise ValueError("invalid_jira_updated_timestamp")
                if latest is None or _jira_ts(latest) is None or updated_ts > _jira_ts(latest):
                    latest = updated
            if page_records:
                jira_history_upsert_batch(database, project, page_records, now=stamp)
            token = page.get("nextPageToken")
            complete = page.get("isLast") is True or not token
            _checkpoint_write(
                database, project,
                updated_after=latest if complete else checkpoint.get("updated_after"),
                pending_updated_after=None if complete else latest,
                next_page_token=None if complete else token,
                last_success=stamp if complete else checkpoint.get("last_success"),
                last_error=None, last_status="ok" if complete else "incomplete",
                pages=(checkpoint.get("pages") or 0) + pages,
            )
            if complete:
                break
            if sleeper:
                sleeper(0)
        workspace_publish_event(database, "jira.knowledge_synced", project, {"indexed": indexed, "pages": pages}, now=stamp)
        workspace_consume_pending(database, now=stamp)
        return {
            "ok": True,
            "indexed": indexed,
            "pages": pages,
            "read_only": True,
            "write_attempted": False,
            "local_resolving_blocked": False,
            "checkpoint": jira_history_checkpoint(database, project),
        }
    except PermissionError:
        jira_history_revoke_project(database, project, now=stamp)
        _checkpoint_write(database, project, last_error="permissions_revoked", last_status="forbidden")
        return {"ok": False, "reason": "permissions_revoked", "read_only": True, "local_resolving_blocked": False}
    except Exception as exc:
        status = "rate_limited" if "429" in str(exc) or type(exc).__name__ == "JiraRateLimited" else "error"
        delay = min(30, 2 ** min(pages + 1, 4))
        retry_after = getattr(exc, "retry_after", None)
        try:
            if retry_after is not None:
                delay = min(30, max(delay, int(float(retry_after))))
        except (TypeError, ValueError):
            pass
        if sleeper:
            sleeper(delay)
        _checkpoint_write(database, project, last_error=type(exc).__name__, last_status=status)
        return {
            "ok": False,
            "reason": status,
            "error": type(exc).__name__,
            "backoff_seconds": delay,
            "read_only": True,
            "local_resolving_blocked": False,
        }
    finally:
        with workspace_sqlite(database) as db, db:
            db.execute("DELETE FROM jira_history_sync_leases WHERE project=? AND owner=?", (project, owner))


def jira_history_health(database, project):
    checkpoint = jira_history_checkpoint(database, project)
    with workspace_sqlite(database) as db:
        total = db.execute("SELECT COUNT(*) FROM jira_history_issues WHERE project=?", (project,)).fetchone()[0]
        inaccessible = db.execute("SELECT COUNT(*) FROM jira_history_issues WHERE project=? AND accessible=0", (project,)).fetchone()[0]
    return {
        **checkpoint,
        "indexed": total,
        "inaccessible": inaccessible,
        "read_only_default": True,
        "write_separately_controlled": True,
        "authority": "none",
    }
