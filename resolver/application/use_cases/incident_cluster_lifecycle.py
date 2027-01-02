"""Operator merge, split, and reopen on clusters produced by the existing correlator.

Automatic grouping stays in correlate_open_incidents. This module only applies
explicit operator overrides and never hides an independent critical alert unless
an operator asked to merge it.
"""
import json
import time
import uuid

from resolver.application.ports.workspace_store import (
    workspace_port_ensure_schema as workspace_ensure_schema,
    workspace_port_sqlite as workspace_sqlite,
)
from resolver.application.use_cases.workspace_events import workspace_publish_event


def _incident_cluster_members(value):
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (TypeError, ValueError, json.JSONDecodeError):
            value = [part for part in value.split(",") if part]
    return [str(item) for item in (value or []) if item]


def incident_cluster_load_overrides(database, environment="default"):
    workspace_ensure_schema(database)
    rows = []
    with workspace_sqlite(database) as db:
        for row in db.execute(
            "SELECT * FROM incident_cluster_overrides WHERE environment=? ORDER BY created",
            (environment or "default",),
        ):
            rows.append({
                "id": row["id"],
                "kind": row["kind"],
                "cluster_id": row["cluster_id"],
                "member_ids": _incident_cluster_members(row["member_ids"]),
                "state": row["state"],
                "user_id": row["user_id"],
            })
    return rows


def incident_cluster_apply_overrides(correlation, overrides):
    result = dict(correlation or {})
    clusters = [dict(row) for row in (result.get("clusters") or [])]
    for override in overrides or []:
        kind = override.get("kind")
        members = _incident_cluster_members(override.get("member_ids"))
        if kind == "merge" and len(members) >= 2:
            host = None
            kept = []
            combined = list(members)
            for cluster in clusters:
                current = set(cluster.get("member_ids") or [])
                if current & set(members):
                    combined.extend(cluster.get("member_ids") or [])
                    if host is None:
                        host = cluster
                    continue
                kept.append(cluster)
            combined = list(dict.fromkeys(combined))
            if host is None:
                host = {"fingerprint": members[0], "root_incident_id": members[0], "source": "operator_merge"}
            host["member_ids"] = combined
            host["member_count"] = len(combined)
            host["classification"] = "operator_merged"
            host["operator_override"] = "merge"
            host["independent_failure_suppressed"] = False
            kept.append(host)
            clusters = kept
        elif kind == "split" and members:
            split_ids = set(members)
            kept = []
            for cluster in clusters:
                remaining = [item for item in (cluster.get("member_ids") or []) if item not in split_ids]
                extracted = [item for item in (cluster.get("member_ids") or []) if item in split_ids]
                if remaining:
                    cluster["member_ids"] = remaining
                    cluster["member_count"] = len(remaining)
                    cluster["root_incident_id"] = remaining[0]
                    kept.append(cluster)
                for item in extracted:
                    kept.append({
                        "fingerprint": item,
                        "root_incident_id": item,
                        "member_ids": [item],
                        "member_count": 1,
                        "classification": "operator_split",
                        "operator_override": "split",
                        "source": "operator_split",
                    })
            clusters = kept
        elif kind == "reopen":
            target = str(override.get("cluster_id") or (members[0] if members else ""))
            for cluster in clusters:
                if target and (target == str(cluster.get("root_incident_id")) or target in set(cluster.get("member_ids") or [])):
                    cluster["state"] = "reopened"
                    cluster["operator_override"] = "reopen"
            if members and not any(set(members) & set(cluster.get("member_ids") or []) for cluster in clusters):
                clusters.append({
                    "fingerprint": members[0],
                    "root_incident_id": members[0],
                    "member_ids": members,
                    "member_count": len(members),
                    "classification": "reopened",
                    "state": "reopened",
                    "operator_override": "reopen",
                    "source": "operator_reopen",
                })
    result["clusters"] = clusters
    result["operator_overrides_applied"] = bool(overrides)
    result["parallel_correlator"] = False
    result["alerts_preserved"] = True
    return result


def _incident_cluster_record_override(database, *, environment, user_id, kind, member_ids, cluster_id=None, state="open", now=None):
    workspace_ensure_schema(database)
    stamp = time.time() if now is None else now
    ident = uuid.uuid4().hex
    members = _incident_cluster_members(member_ids)
    if not members:
        raise ValueError("cluster_members_required")
    with workspace_sqlite(database) as db, db:
        db.execute(
            "INSERT INTO incident_cluster_overrides(id,environment,kind,cluster_id,member_ids,state,user_id,created) VALUES (?,?,?,?,?,?,?,?)",
            (ident, environment or "default", kind, cluster_id, json.dumps(members), state, user_id, stamp),
        )
    return ident, members, stamp


def incident_cluster_merge(database, *, user_id, environment, member_ids, now=None):
    ident, members, stamp = _incident_cluster_record_override(
        database, environment=environment, user_id=user_id, kind="merge", member_ids=member_ids, now=now,
    )
    try:
        workspace_publish_event(
            database, "incident.correlated", members[0],
            {"override": "merge", "member_ids": members, "environment": environment, "authority": "none"},
            now=stamp, occurrence="merge:" + ident,
        )
    except Exception:
        pass
    return {
        "ok": True,
        "override_id": ident,
        "kind": "merge",
        "member_ids": members,
        "alerts_preserved": True,
        "parallel_correlator": False,
        "authority": "none",
        "execution_authorized": False,
    }


def incident_cluster_split(database, *, user_id, environment, member_ids, cluster_id=None, now=None):
    ident, members, stamp = _incident_cluster_record_override(
        database, environment=environment, user_id=user_id, kind="split", member_ids=member_ids, cluster_id=cluster_id, now=now,
    )
    try:
        workspace_publish_event(
            database, "incident.correlated", members[0],
            {"override": "split", "member_ids": members, "environment": environment, "authority": "none"},
            now=stamp, occurrence="split:" + ident,
        )
    except Exception:
        pass
    return {
        "ok": True,
        "override_id": ident,
        "kind": "split",
        "member_ids": members,
        "alerts_preserved": True,
        "parallel_correlator": False,
        "authority": "none",
        "execution_authorized": False,
    }


def incident_cluster_reopen(database, *, user_id, environment, member_ids, cluster_id=None, now=None):
    ident, members, stamp = _incident_cluster_record_override(
        database, environment=environment, user_id=user_id, kind="reopen", member_ids=member_ids,
        cluster_id=cluster_id, state="reopened", now=now,
    )
    try:
        workspace_publish_event(
            database, "incident.reopened", members[0],
            {"member_ids": members, "environment": environment, "authority": "none"},
            now=stamp, occurrence="reopen:" + ident,
        )
    except Exception:
        pass
    return {
        "ok": True,
        "override_id": ident,
        "kind": "reopen",
        "member_ids": members,
        "state": "reopened",
        "alerts_preserved": True,
        "authority": "none",
        "execution_authorized": False,
    }
