#!/usr/bin/env python3
"""Render production UI screenshots via headless Chrome + mock APIs."""
from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / "ui"
OUT = Path("/opt/cursor/artifacts/ui-ux-screenshots")
# Acceptance widths: phones + tablet + desktop. Pages sampled across matrix.
WIDTHS = [320, 375, 390, 430, 768, 1024, 1440, 1920]
PAGES = [
    "home",
    "infrastructure",
    "incidents",
    "jarvis",
    "automations",
    "integrations",
    "deployment",
    "settings",
]

FIXTURES = {
    "/health": {"status": "ok", "version": "2.38"},
    "/auth/session": {
        "authenticated": True,
        "username": "admin",
        "csrf": "mock-csrf-token-for-ui-screenshots",
    },
    "/health/inventory": {"devices": 14},
    "/device-operations": [{"id": "op-1", "status": "pending", "summary": "Approve DNS TTL change"}],
    "/incidents": [
        {
            "id": "inc-1",
            "state": "open",
            "event": {"labels": {"alertname": "WANLatencyHigh", "severity": "critical", "jira": "OPS-42"}},
            "resolver": {
                "phase": "resolving",
                "attempts": 1,
                "grafana": "pending",
                "generation": 3,
                "detail": "Planning multi-WAN fail-over verification.",
            },
            "resolver_journal": [{"step": "detected"}, {"step": "diagnosing"}],
            "root_cause_candidates": [{"id": "starlink", "score": 0.62}],
            "recurrence": {"occurrences": 2},
        }
    ],
    "/budget": {
        "monthly": 12.5,
        "daily": 1.2,
        "forecast": 18.0,
        "remaining": 37.5,
        "measured": 10.0,
        "reserved": 2.5,
        "model": "hybrid",
        "calls": 42,
        "timezone": "Europe/Bratislava",
        "settings": {
            "monthly": 50,
            "daily": 5,
            "incident": 2,
            "calls": 500,
            "attempts": 3,
            "interval": 15,
            "steps": 8,
            "reasoning_mode": 1,
            "eur_per_usd": 0.92,
            "prior_month_usd": 0,
            "prior_today_usd": 0,
        },
        "tokens": {},
        "days": {},
        "recent": [],
        "groups": {},
        "tariff": {},
        "weekly": {},
        "total": 12.5,
    },
    "/resolver": {
        "settings": {
            "ai_mode": "hybrid",
            "auto_mode": "safe",
            "emergency_stop": False,
            "analysis_model": "gpt-local",
            "resolution_model": "gpt-local",
            "verification_model": "gpt-local",
            "local_model": "qwen2.5:7b",
            "max_attempts": 3,
            "retry_seconds": 3600,
            "verify_seconds": 60,
            "deadline_seconds": 7200,
        },
        "models": ["gpt-local", "cloud-default"],
        "runbooks": [{"id": "alloy-start", "execution_status": "enrolled", "rollback_tested": True}],
        "workers": {"resolver": {"status": "ok", "age_seconds": 12, "consecutive_errors": 0}},
        "local_backend": {"status": "ok", "model": "qwen2.5:7b"},
    },
    "/ready": {
        "ready": True,
        "agent_version": "2.38",
        "available_version": "2.38",
        "release_sha": "df11bbaaeef407bd74aadb07c68f49fd725c6898",
        "unified_stop_active": False,
        "unresolved_claims": 0,
        "quarantined_claims": 0,
    },
    "/sessions": [{"id": "legacy", "title": "Default"}],
    "/history": [],
    "/integrations": {
        "schemas": {
            "ssh": {"help": "SSH private key stays server-side.", "fields": ["username", "private_key"]},
            "jira": {"help": "Create API token in Jira account settings.", "fields": ["email", "token", "project"]},
        },
        "profiles": [
            {
                "integration": "jira",
                "device": "ops",
                "connection": {"status": "ok", "checked_at": 1765540000},
            }
        ],
    },
    "/approvals": [],
    "/knowledge": [],
    "/policy": {"chat_auto": False, "incident_auto": False},
    "/topology": {
        "nodes": ["ccr2004", "crs310", "starlink", "technitium"],
        "edges": [
            {"source": "ccr2004", "target": "crs310", "confidence": "reciprocal", "kind": "neighbor"},
            {"source": "ccr2004", "target": "starlink", "confidence": "single_sided", "kind": "mapping"},
            {"source": "ccr2004", "target": "technitium", "kind": "enrolled_dependency"},
        ],
        "dependency_status": "observed",
        "wifi_clients": [],
    },
    "/wan-health": {"probes": [{"name": "starlink", "ok": True}]},
    "/ai-quality": {"score": 0.9},
    "/model-registry": {"feature": "JI-12.1", "models": [], "providers": [], "lifecycle": [], "authority": "none", "production_go": False},
    "/personal-automation": {"rules": []},
    "/platform-reliability": {"ok": True},
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # noqa: A003
        return

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            return self._send(200, (UI / "index.html").read_bytes(), "text/html; charset=utf-8")
        if path == "/sw.js":
            return self._send(200, (UI / "sw.js").read_bytes(), "application/javascript; charset=utf-8")
        if path == "/manifest.webmanifest":
            return self._send(200, (UI / "manifest.webmanifest").read_bytes(), "application/manifest+json")
        if path == "/ui-icon.svg":
            return self._send(200, (UI / "icon.svg").read_bytes(), "image/svg+xml")
        if path == "/offline.html":
            return self._send(200, (UI / "offline.html").read_bytes(), "text/html; charset=utf-8")
        if path in FIXTURES:
            return self._send(200, json.dumps(FIXTURES[path]).encode(), "application/json")
        return self._send(404, b'{"error":"not_found"}', "application/json")

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        _ = self.rfile.read(length)
        path = urlparse(self.path).path
        if path == "/auth/login":
            return self._send(
                200,
                json.dumps({"ok": True, "username": "admin", "csrf": "mock-csrf-token-for-ui-screenshots", "next": "#home"}).encode(),
                "application/json",
            )
        if path == "/auth/logout":
            return self._send(200, json.dumps({"ok": True}).encode(), "application/json")
        if path in FIXTURES or path in {"/chat", "/decision", "/device-decision", "/resolver-local-test", "/auth/password"}:
            return self._send(200, json.dumps({"status": "ok"}).encode(), "application/json")
        return self._send(404, b'{"error":"not_found"}', "application/json")


def shoot(chrome: str, url: str, out: Path, width: int) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        out.unlink()
    with tempfile.TemporaryDirectory() as tmp:
        cmd = [
            chrome,
            "--headless=new",
            "--disable-gpu",
            "--hide-scrollbars",
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--disable-software-rasterizer",
            f"--window-size={width},920",
            f"--screenshot={out}",
            url,
        ]
        proc = subprocess.Popen(
            cmd,
            cwd=tmp,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        deadline = time.time() + 12
        while time.time() < deadline:
            if out.exists() and out.stat().st_size > 1000:
                break
            if proc.poll() is not None:
                break
            time.sleep(0.2)
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
    if not out.exists() or out.stat().st_size < 1000:
        raise SystemExit(f"screenshot missing/empty: {out}")


def main() -> int:
    chrome = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
    if not chrome:
        raise SystemExit("chrome not found")
    OUT.mkdir(parents=True, exist_ok=True)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    manifest = []
    try:
        for width in WIDTHS:
            for page in PAGES:
                url = f"http://127.0.0.1:{port}/?ts={width}-{page}#{page}"
                out = OUT / f"{page}-{width}px.png"
                shoot(chrome, url, out, width)
                manifest.append({"page": page, "width": width, "path": str(out), "bytes": out.stat().st_size})
                print(f"wrote {out} ({out.stat().st_size}b)", flush=True)
    finally:
        server.shutdown()
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    store = Path("/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/media/ui-ux")
    store.mkdir(parents=True, exist_ok=True)
    for name in (
        "home-1024px.png",
        "home-375px.png",
        "infrastructure-1024px.png",
        "infrastructure-375px.png",
        "incidents-1024px.png",
        "incidents-375px.png",
        "deployment-1024px.png",
        "jarvis-1024px.png",
        "settings-375px.png",
        "automations-1024px.png",
    ):
        src = OUT / name
        if src.exists():
            (store / name).write_bytes(src.read_bytes())
    print(f"manifest {OUT / 'manifest.json'} ({len(manifest)} shots)", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
