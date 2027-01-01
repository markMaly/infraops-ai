#!/usr/bin/env python3
"""Local authenticated UI fixture server backed by real JARVIS 3.1 functions."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from resolver.adaptive_recovery import (  # noqa: E402
    adaptive_feedback_record,
    adaptive_incident_view,
    adaptive_learning_stats,
    adaptive_memory_record,
    adaptive_recovery_migrate,
)
from resolver.dependency_intelligence import (  # noqa: E402
    dependency_candidate_decide,
    dependency_discover,
    dependency_graph_load,
    dependency_graph_persist,
    dependency_map_view,
    dependency_nl_answer,
    dependency_what_if,
)

UI = ROOT / "ui" / "index.html"
NOW = 1_700_000_300
USER = os.environ.get("JARVIS31_UI_USER", "admin")
PASSWORD = os.environ.get("JARVIS31_UI_PASSWORD", "fixture-pass")
SESSIONS: set[str] = set()
CHAT: dict[str, list] = {}
DB = str(Path(tempfile.mkdtemp(prefix="dependency-ui-")) / "agent.db")


def _seed():
    adaptive_recovery_migrate(DB, NOW)
    digest = __import__("hashlib").sha256(b"enroll-plex").hexdigest()
    adaptive_memory_record(
        DB,
        {
            "incident": "inc-plex",
            "generation": 1,
            "site": "site-a",
            "device": "plex",
            "service": "plex",
            "fingerprint": "fp-plex",
            "enrollment_digest": digest,
            "outcome_state": "VERIFIED_SUCCESS",
            "verification_result": "independent",
            "stability_seconds": 1800,
            "action_id": "linux_service_start",
            "recovery_seconds": 42,
            "evidence_ts": NOW - 10,
        },
        NOW,
    )
    graph = dependency_discover(
        DB,
        {
            "nodes": [
                {"id": "plex", "node_type": "APPLICATION", "site": "site-a", "label": "plex"},
                {"id": "qnap", "node_type": "STORAGE", "site": "site-a", "label": "qnap"},
                {"id": "nuc", "node_type": "HOST", "site": "site-a", "label": "nuc"},
                {"id": "NAS-01", "node_type": "STORAGE", "site": "bernolakovo", "label": "NAS-01"},
                {"id": "NAS-01", "node_type": "STORAGE", "site": "malachov", "label": "NAS-01"},
                {"id": "ghost", "node_type": "HOST", "site": "site-a", "label": "ghost"},
            ],
            "edges": [
                {"source": "plex", "target": "qnap", "rel_type": "STORED_ON", "confidence": "CONFIRMED", "site": "site-a", "evidence_source": "enrolled_dependencies"},
                {"source": "plex", "target": "nuc", "rel_type": "HOSTED_ON", "confidence": "CONFIRMED", "site": "site-a", "evidence_source": "enrolled_dependencies"},
            ],
        },
        NOW,
    )
    dependency_graph_persist(DB, graph, NOW)
    with __import__("sqlite3").connect(DB) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO di_candidates(id,source,target,supporting,contradictory,sample_size,first_seen,last_seen,confidence,operator_decision) VALUES (?,?,?,?,?,?,?,?,?,?)",
            ("cand-plex-qnap", "plex", "qnap", '["ep-1","ep-2","ep-3","ep-4","ep-5"]', "[]", 5, NOW, NOW, "INFERRED", "unreviewed"),
        )
        conn.commit()
    return digest


DIGEST = _seed()


def _incident():
    view = adaptive_incident_view(DB, "inc-plex", 1, "site-a", "plex", "fp-plex", DIGEST, NOW)
    return {
        "id": "inc-plex",
        "state": "open",
        "site": "site-a",
        "title": "Plex unavailable",
        "alert_state": "firing",
        "remediation_state": "in_resolution",
        "event": {"labels": {"alertname": "PlexUnavailable", "site": "site-a", "device": "plex", "severity": "warning"}},
        "resolver": {"phase": "diagnosing", "generation": 1, "fingerprint": "fp-plex"},
        "adaptive_recovery": view,
        "jarvis_activity": {"mode": "diagnosing", "headline": "JARVIS analyzuje príčinu"},
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _send(self, status, body, ctype="application/json", cookie=None):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)

    def _authed(self):
        cookie = self.headers.get("Cookie") or ""
        return any(part.strip().startswith("jarvis_session=") and part.strip().split("=", 1)[1] in SESSIONS for part in cookie.split(";"))

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            return self._send(200, UI.read_bytes(), "text/html; charset=utf-8")
        if path == "/auth/session":
            if self._authed():
                return self._send(200, {"authenticated": True, "username": USER, "csrf": "fixture-csrf", "role": "admin"})
            return self._send(401, {"authenticated": False})
        if path in ("/health", "/health/inventory"):
            return self._send(200, {"status": "ok", "devices": 3})
        if not self._authed():
            return self._send(401, {"error": "authentication_required"})
        if path == "/incidents":
            return self._send(200, [_incident()])
        if path == "/incident-center":
            item = _incident()
            return self._send(200, {"ok": True, "summary": {"active": 1, "in_resolution": 1, "resolved_today": None, "counts_trusted": True, "labels_sk": {"active": "Aktívne", "in_resolution": "V riešení", "resolved_today": "Vyriešené dnes"}}, "active_incidents": [item], "recently_resolved": [], "invented_data": False})
        if path == "/adaptive-recovery":
            stats = adaptive_learning_stats(DB, NOW)
            return self._send(200, {"overview": stats, "rollout": {"mode": "DISABLED"}, "authority": "none"})
        if path == "/dependency-intelligence":
            return self._send(200, dependency_map_view(DB, NOW))
        if path == "/sessions":
            return self._send(200, [{"id": "legacy", "title": "Original conversation"}])
        if path.startswith("/history"):
            return self._send(200, CHAT.get("legacy", []))
        if path in ("/grafana-incident-health",):
            return self._send(200, {"status": "ok", "note_sk": "fixture"})
        if path == "/incident-analytics":
            return self._send(200, {"status": "insufficient_evidence", "invented_data": False})
        return self._send(404, {"error": "not_found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw.decode() or "{}")
        except json.JSONDecodeError:
            body = {}
        path = urlparse(self.path).path
        if path == "/auth/login":
            if body.get("username") == USER and body.get("password") == PASSWORD:
                SESSIONS.add("fixture-session")
                return self._send(200, {"ok": True, "username": USER, "csrf": "fixture-csrf", "next": "#home"}, cookie="jarvis_session=fixture-session; Path=/; SameSite=Lax")
            return self._send(401, {"error": "Invalid credentials."})
        if not self._authed():
            return self._send(401, {"error": "authentication_required"})
        if path == "/dependency-intelligence/candidate":
            return self._send(200, dependency_candidate_decide(DB, body.get("candidate_id"), body.get("action"), NOW))
        if path == "/dependency-intelligence/what-if":
            graph = dependency_graph_load(DB, NOW)
            return self._send(200, dependency_what_if(graph, body.get("question"), body.get("targets") or [], body.get("health"), NOW))
        if path == "/dependency-intelligence/ask":
            graph = dependency_graph_load(DB, NOW)
            return self._send(200, dependency_nl_answer(body.get("question"), graph, None, NOW))
        if path == "/chat":
            message = str(body.get("message") or "")
            graph = dependency_graph_load(DB, NOW)
            context = {}
            prior = next((row[1] for row in reversed(CHAT.get("legacy", [])) if row[0] == "user"), "")
            if prior:
                from resolver.dependency_intelligence import dependency_resolve_assets
                resolved = dependency_resolve_assets(prior, graph)
                if resolved.get("matches") and not resolved.get("ambiguous"):
                    context = {"asset_id": resolved["matches"][0]["id"], "site": resolved["matches"][0].get("site")}
            from resolver.dependency_intelligence import dependency_resolve_assets as resolve_now
            named = resolve_now(message, graph)
            answer = dependency_nl_answer(message, graph, None, NOW, context={} if named.get("matches") else context)
            reply = answer["answer_sk"]
            CHAT.setdefault("legacy", []).append(["user", message])
            CHAT["legacy"].append(["assistant", reply])
            return self._send(200, {"status": "ok", "reply": reply, "answer": reply, "session": "legacy"})
        if path == "/adaptive-recovery/feedback":
            try:
                result = adaptive_feedback_record(
                    DB,
                    body.get("incident"),
                    body.get("generation"),
                    body.get("verdict"),
                    body.get("reason") or "",
                    NOW,
                    operator=USER,
                    decision=body.get("decision"),
                    target=body.get("target"),
                    site=body.get("site"),
                    fingerprint=body.get("fingerprint"),
                )
            except ValueError:
                return self._send(400, {"error": "invalid_feedback", "authority": "none"})
            return self._send(200, result)
        return self._send(404, {"error": "not_found"})


def start(port=8765):
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


if __name__ == "__main__":
    port = int(os.environ.get("JARVIS31_UI_PORT", "8765"))
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print("listening", port, flush=True)
    server.serve_forever()
