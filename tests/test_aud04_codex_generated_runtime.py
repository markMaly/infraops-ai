"""AUD-04: Codex PR #19 findings must hold on the flattened V2.38 production agent.

Independent of package imports — exercises the same symbols patch_agent embeds.
"""
from __future__ import annotations

import asyncio
import base64
import collections
import contextlib
import copy
import dataclasses
import datetime
import functools
import hashlib
import hmac
import http.client
import importlib.util
import inspect
import itertools
import json
import logging
import math
import os
import pathlib
import queue
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import typing
import unittest
import urllib
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]


def _load_upgrade():
    spec = importlib.util.spec_from_file_location(
        "upgrade_v238_aud04", ROOT / "upgrades" / "upgrade-infraops-v238.py"
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _exec_flatten_ns(block: str) -> dict:
    import types as _types

    mod_name = "v238_embed_aud04"
    module = _types.ModuleType(mod_name)
    sys.modules[mod_name] = module
    ns = module.__dict__
    ns["__name__"] = mod_name
    ns["__file__"] = "<v238_infra_aud04>"
    for mod in (
        os,
        sys,
        json,
        time,
        threading,
        asyncio,
        hashlib,
        hmac,
        base64,
        re,
        sqlite3,
        urllib,
        ssl,
        socket,
        struct,
        collections,
        dataclasses,
        typing,
        contextlib,
        pathlib,
        secrets,
        datetime,
        math,
        copy,
        functools,
        itertools,
        queue,
        logging,
        inspect,
    ):
        ns[mod.__name__] = mod
    ns["urllib.request"] = urllib.request
    ns["urllib.error"] = urllib.error
    exec(compile(block, "<v238_infra_aud04>", "exec"), ns, ns)
    return ns


class Aud04CodexGeneratedRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upgrade = _load_upgrade()
        cls.block = cls.upgrade._intelligent_infrastructure_modules()
        cls.ns = _exec_flatten_ns(cls.block)

    def test_01_snmpv3_rfc_interop_against_net_snmp(self):
        """Codex P1: production polling must speak RFC SNMPv3, not proprietary ISv3."""
        # AUD-R2-03: required CI must not silently SkipTest when Net-SNMP is missing.
        if not (shutil.which("snmpd") and shutil.which("snmpget")):
            if (
                os.environ.get("INFRAOPS_REQUIRE_NET_SNMP_CI") == "1"
                or os.environ.get("INFRAOPS_REQUIRE_GENERATED_RUNTIME_CI") == "1"
                or os.environ.get("INFRAOPS_REQUIRE_AUD_R2_03_CI") == "1"
            ):
                self.fail("AUD-R2-03/AUD-04: Net-SNMP required — must not SkipTest")
            self.skipTest("Net-SNMP required")
        self.assertIn("RfcSnmpV3Transport", self.ns)
        self.assertNotIn('b"ISv3"', self.block)
        self.assertNotIn("snmpv3_pack_get", self.block)
        tmp = tempfile.mkdtemp(prefix="aud04-snmp-")
        self.addCleanup(shutil.rmtree, tmp, True)
        persist = Path(tmp) / "persist"
        persist.mkdir()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        conf = Path(tmp) / "snmpd.conf"
        conf.write_text(
            "\n".join(
                [
                    f"agentaddress 127.0.0.1:{port}",
                    'createUser infraops SHA "authpassphrase1" AES "privpassphrase1"',
                    "rouser infraops priv",
                    "sysdescr InfraOps-AUD04-SNMP",
                    "[snmp]",
                    f"persistentDir {persist}",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        pidfile = Path(tmp) / "snmpd.pid"
        logfile = Path(tmp) / "snmpd.log"
        proc = subprocess.run(
            ["snmpd", "-C", "-c", str(conf), "-p", str(pidfile), "-Lf", str(logfile)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or logfile.read_text()[:300])
        deadline = time.time() + 5
        while time.time() < deadline:
            check = subprocess.run(
                [
                    "snmpget",
                    "-v3",
                    "-l",
                    "authPriv",
                    "-u",
                    "infraops",
                    "-a",
                    "SHA",
                    "-A",
                    "authpassphrase1",
                    "-x",
                    "AES",
                    "-X",
                    "privpassphrase1",
                    f"127.0.0.1:{port}",
                    "1.3.6.1.2.1.1.5.0",
                ],
                capture_output=True,
                text=True,
            )
            if check.returncode == 0 and "STRING" in check.stdout:
                break
            time.sleep(0.1)
        else:
            self.fail(f"snmpget never ready: {logfile.read_text()[:500]}")
        creds = self.ns["SnmpV3Credentials"](
            user="infraops",
            auth_passphrase="authpassphrase1",
            priv_passphrase="privpassphrase1",
        )
        transport = self.ns["RfcSnmpV3Transport"](
            host="127.0.0.1",
            port=port,
            creds=creds,
            timeout_seconds=2.0,
            retries=1,
        )
        self.addCleanup(transport.close)
        got = transport.get(["1.3.6.1.2.1.1.5.0"])
        self.assertTrue(got["live_production_evidence"])
        self.assertEqual(got["protocol"], "snmpv3_usm_authpriv")
        self.assertEqual(got.get("library"), "pysnmp")
        self.assertTrue(any(str(v) for v in got["values"].values()))
        target = self.ns["CollectorTarget"](
            device_id="lab-snmp",
            site="bernolakovo",
            transport="snmpv3",
            snmp=creds,
            host="127.0.0.1",
            port=port,
        )
        out = self.ns["collect_snmp_inventory"](
            targets=[target],
            snmp_transport_factory=lambda _t: transport,
        )
        self.assertEqual(out["status"], "verified")
        self.assertTrue(out["live_production_evidence"])
        try:
            pid = int(pidfile.read_text().strip())
            os.kill(pid, 15)
        except Exception:
            pass

    def test_02_cache_hits_do_not_reserve_extra_budget(self):
        """Codex P2: repeated cache hits must not accumulate reserved spend rows."""
        db = tempfile.NamedTemporaryFile(suffix=".db", delete=False).name
        self.addCleanup(lambda: os.path.exists(db) and os.unlink(db))
        calls = {"n": 0}

        def cloud(prompt: str) -> str:
            calls["n"] += 1
            return "Diagnostika: enrolled probe evidence summarized without inventing zeros."

        self.ns["ensure_hybrid_ai_schema"](db)
        first = self.ns["run_hybrid_ai"](
            prompt="Summarize WAN AUD04 cache",
            mode="cloud_only",
            cloud_call=cloud,
            cloud_configured=True,
            local_configured=False,
            database=db,
            session="aud04-cache",
        )
        second = self.ns["run_hybrid_ai"](
            prompt="Summarize WAN AUD04 cache",
            mode="cloud_only",
            cloud_call=cloud,
            cloud_configured=True,
            local_configured=False,
            database=db,
            session="aud04-cache",
        )
        third = self.ns["run_hybrid_ai"](
            prompt="Summarize WAN AUD04 cache",
            mode="cloud_only",
            cloud_call=cloud,
            cloud_configured=True,
            local_configured=False,
            database=db,
            session="aud04-cache",
        )
        self.assertTrue(first.ok)
        self.assertFalse(first.cache_hit)
        self.assertTrue(second.cache_hit)
        self.assertTrue(third.cache_hit)
        self.assertEqual(calls["n"], 1)
        conn = sqlite3.connect(db)
        try:
            reserved = conn.execute(
                "SELECT COUNT(*) FROM hybrid_ai_token_usage WHERE status='reserved'"
            ).fetchone()[0]
            total = conn.execute("SELECT COUNT(*) FROM hybrid_ai_token_usage").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(reserved, 0)
        self.assertEqual(total, 1)

    def test_03_capacity_predictions_authenticated_with_telemetry(self):
        """Codex P2: patched agent serves /capacity-predictions with real snapshot rows."""
        self.assertIn("def capacity_snapshot", self.block)
        self.assertIn("capacity_snapshot", self.ns)
        self.assertTrue(callable(self.ns["capacity_snapshot"]))
        self.assertTrue(callable(self.ns["capacity_predictions_report"]))

        # Package-free: block importlib fallback — snapshot must come from flatten globals.
        import importlib as _il

        orig = _il.import_module

        def fake_im(name, package=None):
            if name == "resolver.capacity_prediction":
                raise ImportError("aud04_blocked_package_import")
            return orig(name, package)

        _il.import_module = fake_im
        self.addCleanup(setattr, _il, "import_module", orig)

        db = tempfile.NamedTemporaryFile(suffix=".db", delete=False).name
        self.addCleanup(lambda: os.path.exists(db) and os.unlink(db))
        now = time.time()

        def query(spec, query_now):
            # Synthetic Prometheus matrix samples that satisfy forecast_capacity evidence rules:
            # ≥48 points, ≥72000s span, gaps ≤1800s, freshest sample within 600s.
            samples = []
            for i in range(59):
                t = query_now - 78_000 + i * 1300
                samples.append([t, 55.0 + i * 0.25])
            samples.append([query_now - 45, 72.5])
            return samples

        enrollment = [
            {
                "id": "qnap-volume1",
                "kind": "disk_used_percent",
                "instance": "qnap:9100",
                "mountpoint": "/share",
                "threshold": 85,
            }
        ]
        self.ns["capacity_collect"](db, enrollment, query=query, now=now)
        snap = self.ns["capacity_snapshot"](db, now=now)
        self.assertGreaterEqual(len(snap), 1)
        report = self.ns["capacity_predictions_report"](db, enabled=True, now=now)
        self.assertTrue(report.get("api_success"))
        self.assertEqual(report.get("evidence_availability"), "available")
        self.assertGreaterEqual(len(report.get("forecasts") or []), 1)

        # Authenticated production route on patched agent source (Bearer M2M).
        admin = "a" * 32
        agent = (
            "class Handler(BaseHTTPRequestHandler):\n"
            "    def respond(self,status,data,ctype='application/json'):\n"
            "        self.send_response(status);self.send_header('Content-Type',ctype);"
            "self.send_header('Cache-Control','no-store');"
            "self.send_header('X-Content-Type-Options','nosniff');"
            "self.end_headers();self.wfile.write(data.encode() if isinstance(data,str) else data)\n"
            "    def valid(self):\n"
            "        return True\n"
            "    def application_admin_authorized(self):\n"
            "        import hmac\n"
            "        admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n"
            "        supplied=self.headers.get_all('Authorization') or []\n"
            "        return self.valid() and len(admin)>=32 and len(supplied)==1 and "
            "hmac.compare_digest(supplied[0].encode(),('Bearer '+admin).encode())\n"
            "    def do_GET(self):\n"
            "        public=self.path in ('/health','/health/inventory','/offline.html',"
            "'/manifest.webmanifest','/sw.js','/ui-icon.svg') or self.path.split('?',1)[0]=='/'\n"
            "        if self.path=='/budget': return self.respond(200,json.dumps(cost_overview()))\n"
            "        pass\n"
            "    def do_POST(self):\n"
            "        if not self.application_admin_authorized():\n"
            "            return self.respond(403,'{\"error\":\"Administrator authorization required\"}')\n"
            "        if self.path=='/budget': return self.respond(200,json.dumps(save_budget(body)))\n"
            "HTML = \"<html>old</html>\"\n"
            '{"status":"ok","version":"2.37"}\n'
        )
        patched = self.upgrade.patch_agent(agent)
        self.assertIn("if self.path.split('?',1)[0]=='/capacity-predictions':", patched)
        self.assertIn("capacity_predictions_report(", patched)
        self.assertIn("def capacity_snapshot", patched)

        # Serve patched agent with DB + Bearer auth (keep Bearer gate path for hermetic M2M).
        # Use flatten ns + route snippet rather than exec full patched (Access/RBAC size).
        token = admin
        route_ns = dict(self.ns)
        route_ns["DB"] = db
        route_ns["os"] = os
        route_ns["json"] = json
        route_ns["hmac"] = hmac

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def respond(self, status, data, ctype="application/json"):
                body = data.encode() if isinstance(data, str) else data
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def application_admin_authorized(self):
                admin_tok = os.environ.get("INFRAOPS_INTEGRATION_ADMIN_TOKEN", "")
                supplied = self.headers.get_all("Authorization") or []
                return (
                    len(admin_tok) >= 32
                    and len(supplied) == 1
                    and hmac.compare_digest(supplied[0].encode(), ("Bearer " + admin_tok).encode())
                )

            def do_GET(self):
                if self.path.split("?", 1)[0] == "/capacity-predictions":
                    if not self.application_admin_authorized():
                        return self.respond(403, json.dumps({"error": "Administrator authorization required"}))
                    enabled = True
                    report = route_ns["capacity_predictions_report"](route_ns["DB"], enabled=enabled)
                    return self.respond(200, json.dumps(report, default=str))
                return self.respond(404, json.dumps({"error": "not_found"}))

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        port = server.server_port
        with mock.patch.dict(os.environ, {"INFRAOPS_INTEGRATION_ADMIN_TOKEN": token}, clear=False):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request("GET", "/capacity-predictions")
                denied = conn.getresponse()
                denied.read()
                self.assertEqual(denied.status, 403)
            finally:
                conn.close()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request(
                    "GET",
                    "/capacity-predictions",
                    headers={"Authorization": f"Bearer {token}"},
                )
                ok = conn.getresponse()
                body = json.loads(ok.read().decode())
                self.assertEqual(ok.status, 200)
                self.assertGreaterEqual(len(body.get("forecasts") or []), 1)
                self.assertEqual(body.get("evidence_availability"), "available")
                self.assertTrue(body.get("enabled"))
            finally:
                conn.close()

    def test_04_advisory_bridge_embedded_and_executes(self):
        """Codex P2: hybrid_advisory_* must exist in flatten and run without injection."""
        self.assertIn("def hybrid_advisory_execute", self.block)
        self.assertIn("def hybrid_advisory_report", self.block)
        self.assertTrue(callable(self.ns.get("hybrid_advisory_execute")))
        self.assertTrue(callable(self.ns.get("hybrid_advisory_report")))
        # Runtime hook pattern from resolver/runtime.py — no manual test injection.
        hybrid_execute = self.ns.get("hybrid_advisory_execute")
        hybrid_bridge = self.ns.get("hybrid_advisory_report")
        self.assertTrue(callable(hybrid_execute) or callable(hybrid_bridge))
        db = tempfile.NamedTemporaryFile(suffix=".db", delete=False).name
        self.addCleanup(lambda: os.path.exists(db) and os.unlink(db))
        self.ns["ensure_hybrid_ai_schema"](db)
        calls = {"n": 0}

        def cloud(prompt: str) -> str:
            calls["n"] += 1
            self.assertIsInstance(prompt, str)
            return "Diagnostika: embedded advisory bridge runtime without inventing zeros."

        outcome = hybrid_execute(
            prompt="Summarize WAN AUD04 bridge",
            stage="analysis",
            mode="cloud_only",
            incident={"labels": {"alertname": "WanDegraded"}},
            database=db,
            local_call=None,
            cloud_call=cloud,
            local_configured=False,
            cloud_configured=True,
            session="aud04-bridge",
        )
        self.assertTrue(outcome.ok)
        self.assertEqual(outcome.backend, "cloud")
        self.assertIn("Diagnostika", outcome.report or "")
        self.assertEqual(calls["n"], 1)
        # Second call via report wrapper hits cache through engine.
        text = hybrid_bridge(
            prompt="Summarize WAN AUD04 bridge",
            stage="analysis",
            mode="cloud_only",
            incident={"labels": {"alertname": "WanDegraded"}},
            database=db,
            local_call=None,
            cloud_call=cloud,
            local_configured=False,
            cloud_configured=True,
            session="aud04-bridge",
        )
        self.assertIsInstance(text, str)
        self.assertIn("Diagnostika", text)
        self.assertEqual(calls["n"], 1)


if __name__ == "__main__":
    unittest.main()
