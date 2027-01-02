"""HTTP mapping for the operations workspace. Authorization is server-side."""
import json
from urllib.parse import parse_qs, urlsplit

from resolver.application.use_cases.action_catalog import action_catalog_authorize, action_catalog_build
from resolver.application.use_cases.jira_history import jira_history_health, jira_history_search_local
from resolver.application.use_cases.jira_updates import jira_update_preview, jira_update_record_comment
from resolver.application.use_cases.operations_workspace import (
    operations_workspace_events,
    operations_workspace_jira_sync,
    operations_workspace_search,
    operations_workspace_simulate_restart,
    operations_workspace_summary,
    operations_workspace_timeline,
)
from resolver.application.use_cases.recurring_problems import recurring_problem_bind_jira, recurring_problem_view
from resolver.application.use_cases.resolution_execution import resolution_request_begin, resolution_request_verify
from resolver.application.use_cases.user_preferences import (
    user_learning_inspect,
    user_learning_reset,
    user_preferences_get,
    user_preferences_migrate,
    user_preferences_put,
)
from resolver.application.use_cases.workspace_chat import workspace_chat_answer
from resolver.application.use_cases.workspace_events import workspace_consume_pending

WORKSPACE_GET_PATHS = frozenset({
    "/operations-workspace",
    "/operations-workspace/preferences",
    "/operations-workspace/search",
    "/operations-workspace/timeline",
    "/operations-workspace/problems",
    "/operations-workspace/jira",
    "/operations-workspace/events",
    "/operations-workspace/learning",
    "/operations-workspace/actions",
    "/operations-workspace/diagnose",
    "/operations-workspace/snapshot",
    "/operations-workspace/cache",
    "/operations-workspace/cache/metrics",
    "/operations-workspace/intelligence",
    "/operations-workspace/intelligence/metrics",
})
WORKSPACE_POST_PATHS = frozenset({
    "/operations-workspace/preferences",
    "/operations-workspace/migrate-preferences",
    "/operations-workspace/actions/execute",
    "/operations-workspace/jira/sync",
    "/operations-workspace/jira/preview",
    "/operations-workspace/chat",
    "/operations-workspace/simulate",
    "/operations-workspace/intelligence/investigate",
    "/operations-workspace/intelligence/feedback",
    "/operations-workspace/intelligence/postmortem",
    "/operations-workspace/intelligence/lock",
    "/operations-workspace/intelligence/merge",
    "/operations-workspace/intelligence/split",
    "/operations-workspace/intelligence/reopen",
    "/operations-workspace/intelligence/runbook/propose",
    "/operations-workspace/intelligence/runbook/approve",
    "/operations-workspace/intelligence/postmortem/publish",
    "/operations-workspace/resolve",
    "/operations-workspace/learning/reset",
    "/operations-workspace/problems/bind",
    "/operations-workspace/cache",
})


def _query(path):
    parsed = urlsplit(path)
    return parsed.path, {k: v[-1] for k, v in parse_qs(parsed.query).items()}


def operations_workspace_identity_from_handler(handler):
    identity = None
    resolver = globals().get("resolve_request_identity")
    if resolver is None:
        try:
            from resolver.admin_browser_auth import resolve_request_identity as resolver
        except Exception:
            resolver = None
    if callable(resolver):
        try:
            identity = resolver(
                host_valid=handler.valid() if hasattr(handler, "valid") else True,
                authorization_values=handler.headers.get_all("Authorization") or [],
                cookie_header=handler.headers.get("Cookie"),
                csrf_header=handler.headers.get("X-Jarvis-CSRF") or handler.headers.get("X-CSRF-Token"),
                method=handler.command,
                origin_header=handler.headers.get("Origin"),
                host_header=handler.headers.get("Host"),
                trusted_hosts=None,
                sec_fetch_site=handler.headers.get("Sec-Fetch-Site"),
                access_headers=handler.headers,
            )
        except Exception:
            identity = None
    if identity is None:
        return None
    cookie = handler.headers.get("Cookie") if hasattr(handler, "headers") else None
    sso = globals().get("access_sso_primary")
    sso_on = False
    if callable(sso):
        try:
            sso_on = bool(sso())
        except Exception:
            sso_on = False
    elif cookie and "jarvis_admin_session=" in str(cookie):
        sso_on = True
    if sso_on or (cookie and "jarvis_admin_session=" in str(cookie)):
        validate = globals().get("validate_session")
        parse_cookie = globals().get("parse_cookie_header")
        cookie_name = globals().get("COOKIE_NAME") or "jarvis_admin_session"
        if not callable(validate) or not callable(parse_cookie):
            try:
                from resolver.admin_browser_auth import COOKIE_NAME as cookie_name, parse_cookie_header as parse_cookie, validate_session as validate
            except Exception:
                return None
        session_id = parse_cookie(cookie, cookie_name) if cookie else None
        if not session_id or not validate(session_id, require_csrf=False):
            return None
    return {"user_id": identity.username, "role": identity.role, "kind": identity.kind}


def operations_workspace_http_dispatch(handler, database, body=None):
    path, query = _query(handler.path)
    if "integration_management_http_dispatch" in globals() and integration_management_http_dispatch(handler, database, body):
        return True
    if path not in WORKSPACE_GET_PATHS and path not in WORKSPACE_POST_PATHS:
        return False
    if not handler.application_admin_authorized():
        handler.respond(403, json.dumps({"error": "Administrator authorization required", "authority": "none"}))
        return True
    ident = operations_workspace_identity_from_handler(handler)
    if not ident or not ident.get("user_id"):
        handler.respond(403, json.dumps({"error": "verified_identity_required", "authority": "none"}))
        return True
    user_id = ident["user_id"]
    role = ident.get("role") or "admin"
    env = query.get("environment") or (body or {}).get("environment") or "default"
    try:
        if handler.command == "GET" and path == "/operations-workspace/events":
            return _sse(handler, database, query, user_id=user_id, environment=env)
        if handler.command == "GET" and path in ("/operations-workspace", "/operations-workspace/snapshot"):
            from resolver.application.use_cases.cache_runtime import cache_aside_get
            cached = cache_aside_get(
                "dashboard",
                lambda: operations_workspace_summary(database, user_id=user_id, environment=env, role=role),
                environment=env,
                user_id=user_id,
                tags=("dashboard", "dashboard:" + str(env), "incidents"),
            )
            payload = cached.get("value") if isinstance(cached, dict) else None
            if not isinstance(payload, dict):
                payload = operations_workspace_summary(database, user_id=user_id, environment=env, role=role)
            handler.respond(200, json.dumps(payload, default=str))
            return True
        if handler.command == "GET" and path == "/operations-workspace/preferences":
            handler.respond(200, json.dumps(user_preferences_get(database, user_id, env), default=str))
            return True
        if handler.command == "GET" and path == "/operations-workspace/search":
            handler.respond(200, json.dumps(operations_workspace_search(database, query.get("q") or "", user_id=user_id, environment=env), default=str))
            return True
        if handler.command == "GET" and path == "/operations-workspace/timeline":
            handler.respond(200, json.dumps(operations_workspace_timeline(database, incident=query.get("incident"), kind=query.get("kind"), user_id=user_id, environment=env), default=str))
            return True
        if handler.command == "GET" and path == "/operations-workspace/problems":
            handler.respond(200, json.dumps(recurring_problem_view(database, environment=env, user_id=user_id), default=str))
            return True
        if handler.command == "GET" and path == "/operations-workspace/jira":
            project = query.get("project") or "OPS"
            handler.respond(200, json.dumps({
                "health": jira_history_health(database, project),
                "issues": jira_history_search_local(database, query.get("q"), limit=20, environment=env, user_id=user_id),
                "user_id": user_id,
                "environment": env,
                "read_only": True,
                "authority": "none",
            }, default=str))
            return True
        if handler.command == "GET" and path == "/operations-workspace/learning":
            handler.respond(200, json.dumps(user_learning_inspect(database, user_id, env), default=str))
            return True
        if handler.command == "GET" and path == "/operations-workspace/diagnose":
            catalog = action_catalog_build(
                [{"id": query.get("target") or "dns", "kind": query.get("kind") or "technitium", "enrolled": True}],
                role=role,
                mode=query.get("mode") or "SIMPLE",
            )
            action_id = query.get("id") or "diagnose_dns"
            action = next((row for row in catalog["actions"] if row.get("id") == action_id), None)
            decision = action_catalog_authorize(action or {}, role=role, mode=query.get("mode") or "SIMPLE")
            status = 200 if decision.get("allowed") else 403
            handler.respond(status, json.dumps({
                **decision,
                "action": action,
                "observe_only": True,
                "frontend_authorization_trusted": False,
            }, default=str))
            return True
        if handler.command == "GET" and path == "/operations-workspace/intelligence":
            from resolver.application.use_cases.incident_investigation import incident_investigation_run
            handler.respond(200, json.dumps(incident_investigation_run(
                database, user_id=user_id, environment=env, incident_id=query.get("incident"),
            ), default=str))
            return True
        if handler.command == "GET" and path == "/operations-workspace/intelligence/metrics":
            from resolver.application.use_cases.incident_investigation import incident_intelligence_metrics
            handler.respond(200, json.dumps(incident_intelligence_metrics(database, user_id=user_id, environment=env), default=str))
            return True
        if handler.command == "GET" and path == "/operations-workspace/cache":
            from resolver.application.use_cases.cache_invalidation import cache_admin_status
            handler.respond(200, json.dumps(cache_admin_status(), default=str))
            return True
        if handler.command == "GET" and path == "/operations-workspace/cache/metrics":
            from resolver.application.ports.cache import cache_port_metrics_text
            handler.respond(200, cache_port_metrics_text())
            return True
        if handler.command == "GET" and path == "/operations-workspace/actions":
            handler.respond(200, json.dumps(action_catalog_build(
                [{"id": query.get("target") or "dns", "kind": query.get("kind") or "technitium", "enrolled": True}],
                role=role,
                mode=query.get("mode") or "SIMPLE",
            ), default=str))
            return True
        body = body if isinstance(body, dict) else {}
        if path == "/operations-workspace/preferences":
            handler.respond(200, json.dumps(user_preferences_put(database, user_id, body, env, expected_revision=body.get("revision")), default=str))
            return True
        if path == "/operations-workspace/migrate-preferences":
            handler.respond(200, json.dumps(user_preferences_migrate(database, user_id, body.get("local") or body, env), default=str))
            return True
        if path == "/operations-workspace/actions/execute":
            action = body.get("action") if isinstance(body.get("action"), dict) else body
            decision = action_catalog_authorize(
                action, role=role, mode=body.get("mode") or "SIMPLE",
                client_risk=body.get("risk"), client_authorized=body.get("authorized"),
            )
            status = 200 if decision.get("allowed") else 403
            if decision.get("reason") == "approval_required":
                status = 409
            handler.respond(status, json.dumps({**decision, "frontend_authorization_trusted": False}, default=str))
            return True
        if path == "/operations-workspace/jira/sync":
            handler.respond(200, json.dumps(operations_workspace_jira_sync(database, project=body.get("project")), default=str))
            return True
        if path == "/operations-workspace/jira/preview":
            preview = jira_update_preview(body.get("incident") or {}, body.get("evidence") or {})
            recorded = jira_update_record_comment(database, body.get("issue_key") or "PREVIEW", preview["digest"])
            handler.respond(200, json.dumps({**preview, **recorded}, default=str))
            return True
        if path == "/operations-workspace/chat":
            ctx = dict(body.get("context") or {})
            ctx["return_cards"] = True
            handler.respond(200, json.dumps(workspace_chat_answer(
                body.get("message") or "", body.get("session") or "legacy",
                context=ctx, database=database, user_id=user_id, environment=env,
            ), default=str))
            return True
        if path == "/operations-workspace/intelligence/investigate":
            from resolver.application.use_cases.incident_investigation import incident_investigation_run
            handler.respond(200, json.dumps(incident_investigation_run(
                database, user_id=user_id, environment=env, incident_id=body.get("incident"),
                logs=body.get("logs"), changes=body.get("changes"), ai_requested=body.get("ai") is True,
            ), default=str))
            return True
        if path == "/operations-workspace/intelligence/feedback":
            from resolver.application.use_cases.incident_investigation import incident_investigation_feedback
            handler.respond(200, json.dumps(incident_investigation_feedback(
                database, user_id=user_id, environment=env, investigation_id=body.get("investigation_id"),
                verdict=body.get("verdict"), note=body.get("note") or "",
            ), default=str))
            return True
        if path == "/operations-workspace/intelligence/postmortem":
            from resolver.application.use_cases.incident_investigation import incident_investigation_postmortem
            handler.respond(200, json.dumps(incident_investigation_postmortem(
                database, user_id=user_id, environment=env, investigation_id=body.get("investigation_id"),
            ), default=str))
            return True
        if path == "/operations-workspace/intelligence/lock":
            from resolver.application.use_cases.incident_investigation import incident_recovery_lock
            handler.respond(200, json.dumps(incident_recovery_lock(
                database, body.get("incident"), body.get("action"), owner=user_id,
            ), default=str))
            return True
        if path == "/operations-workspace/intelligence/merge":
            from resolver.application.use_cases.incident_cluster_lifecycle import incident_cluster_merge
            handler.respond(200, json.dumps(incident_cluster_merge(
                database, user_id=user_id, environment=env, member_ids=body.get("member_ids"),
            ), default=str))
            return True
        if path == "/operations-workspace/intelligence/split":
            from resolver.application.use_cases.incident_cluster_lifecycle import incident_cluster_split
            handler.respond(200, json.dumps(incident_cluster_split(
                database, user_id=user_id, environment=env, member_ids=body.get("member_ids"),
                cluster_id=body.get("cluster_id"),
            ), default=str))
            return True
        if path == "/operations-workspace/intelligence/reopen":
            from resolver.application.use_cases.incident_cluster_lifecycle import incident_cluster_reopen
            handler.respond(200, json.dumps(incident_cluster_reopen(
                database, user_id=user_id, environment=env, member_ids=body.get("member_ids"),
                cluster_id=body.get("cluster_id"),
            ), default=str))
            return True
        if path == "/operations-workspace/intelligence/runbook/propose":
            from resolver.application.use_cases.incident_runbook_approval import incident_runbook_propose
            handler.respond(200, json.dumps(incident_runbook_propose(
                database, user_id=user_id, environment=env, fingerprint=body.get("fingerprint"),
            ), default=str))
            return True
        if path == "/operations-workspace/intelligence/runbook/approve":
            from resolver.application.use_cases.incident_runbook_approval import incident_runbook_approve
            if role not in ("admin", "operator", "machine"):
                handler.respond(403, json.dumps({"error": "unauthorized", "authority": "none"}))
                return True
            handler.respond(200, json.dumps(incident_runbook_approve(
                database, user_id=user_id, environment=env, runbook_id=body.get("runbook_id"),
                approved=body.get("approved") is True,
            ), default=str))
            return True
        if path == "/operations-workspace/intelligence/postmortem/publish":
            from resolver.application.use_cases.incident_postmortem_publication import incident_postmortem_publish
            handler.respond(200, json.dumps(incident_postmortem_publish(
                database, user_id=user_id, environment=env, investigation_id=body.get("investigation_id"),
                issue_key=body.get("issue_key"), role=role,
            ), default=str))
            return True
        if path == "/operations-workspace/simulate":
            handler.respond(200, json.dumps(operations_workspace_simulate_restart(database, body.get("target"), body.get("action") or "restart"), default=str))
            return True
        if path == "/operations-workspace/resolve":
            if body.get("phase") == "verify":
                result = resolution_request_verify(
                    database, body.get("incident"), body.get("request_id"),
                    healthy=body.get("healthy") is True,
                    elapsed_seconds=float(body.get("elapsed_seconds") or 0),
                    config=body.get("config"),
                )
            else:
                result = resolution_request_begin(database, body.get("incident"), body.get("request_id") or "req", config=body.get("config"))
            handler.respond(200, json.dumps(result, default=str))
            return True
        if path == "/operations-workspace/learning/reset":
            handler.respond(200, json.dumps(user_learning_reset(database, user_id, env), default=str))
            return True
        if path == "/operations-workspace/cache":
            if role not in ("admin", "machine"):
                handler.respond(403, json.dumps({"error": "unauthorized", "authority": "none"}))
                return True
            from resolver.application.use_cases.cache_runtime import cache_admin_action
            handler.respond(200, json.dumps(cache_admin_action(body.get("action") or "status", body), default=str))
            return True
        if path == "/operations-workspace/problems/bind":
            if role not in ("admin", "operator", "machine"):
                handler.respond(403, json.dumps({"error": "unauthorized", "authority": "none"}))
                return True
            handler.respond(200, json.dumps(recurring_problem_bind_jira(database, body.get("problem_id"), body.get("issue_key")), default=str))
            return True
    except ValueError as exc:
        handler.respond(400, json.dumps({"error": str(exc), "authority": "none"}))
        return True
    except Exception as exc:
        handler.respond(503, json.dumps({"error": "operations_workspace_unavailable", "reason": type(exc).__name__, "authority": "none", "production_go": False}))
        return True
    handler.respond(404, json.dumps({"error": "not_found"}))
    return True


def _sse(handler, database, query, *, user_id, environment="default"):
    import time
    cursor = 0
    try:
        cursor = int(query.get("cursor") or handler.headers.get("Last-Event-ID") or 0)
    except (TypeError, ValueError):
        cursor = 0
    from resolver.application.use_cases.workspace_event_hub import (
        workspace_event_hub_subscribe,
        workspace_event_hub_unsubscribe,
        workspace_event_hub_wait,
    )
    snapshot = operations_workspace_summary(database, user_id=user_id, environment=environment)
    events = operations_workspace_events(database, cursor=cursor, user_id=user_id, environment=environment)
    subscribed = workspace_event_hub_subscribe()
    if not subscribed.get("accepted"):
        handler.respond(503, json.dumps({"error": "sse_capacity", "authority": "none"}))
        return True
    handler.send_response(200)
    handler.send_header("Content-Type", "text/event-stream")
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.end_headers()
    def emit(event_name, data, event_id=None):
        if event_id is not None:
            handler.wfile.write(("id: " + str(event_id) + "\n").encode())
        handler.wfile.write(("event: " + event_name + "\n").encode())
        handler.wfile.write(("data: " + json.dumps(data, default=str) + "\n\n").encode())
        handler.wfile.flush()
    emit("snapshot", {"summary": snapshot, "cursor": events.get("cursor"), "user_id": user_id, "environment": environment}, event_id=events.get("cursor") or cursor)
    for event in events.get("events") or []:
        emit(event.get("type") or "message", event, event_id=event.get("sequence"))
    last = events.get("cursor") or cursor
    try:
        hold = float(query.get("hold_seconds") if query.get("hold_seconds") not in (None, "") else 25)
    except (TypeError, ValueError):
        hold = 25
    deadline = time.time() + max(0, min(hold, 25))
    try:
        while time.time() < deadline:
            current = operations_workspace_identity_from_handler(handler)
            if not current or current.get("user_id") != user_id:
                emit("revoked", {"error": "permission_revoked", "authority": "none"}, event_id=last)
                break
            waited = workspace_event_hub_wait(last, timeout=1.0)
            if waited.get("changed"):
                nxt = operations_workspace_events(database, cursor=last, user_id=user_id, environment=environment)
                emitted = 0
                for event in nxt.get("events") or []:
                    emit(event.get("type") or "message", event, event_id=event.get("sequence"))
                    last = event.get("sequence") or last
                    emitted += 1
                    if emitted >= 64:
                        break
            else:
                emit("heartbeat", {"ok": True, "cursor": last, "user_id": user_id}, event_id=last)
            if getattr(handler, "close_connection", False):
                break
    finally:
        workspace_event_hub_unsubscribe()
    return True
