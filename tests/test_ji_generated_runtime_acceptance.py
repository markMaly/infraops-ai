"""JI-01…15 acceptance on flattened V2.38 embed (generated runtime), not package imports only.

Reuses upgrade-infraops-v238 flatten — no parallel modules. Covers mandatory safety
scenarios against the same symbols the NUC runtime would execute after patch_agent.
No UI edits. No soak/NUC claimed.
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
import socket
import sqlite3
import ssl
import struct
import sys
import threading
import time
import types
import typing
import unittest
import urllib
import urllib.error
import urllib.request
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

_JI_SYMBOLS = (
    "unified_infrastructure_context",
    "homepage_daily_brief",
    "hybrid_ai_optimization",
    "cascade_protection_precheck",
    "wan_policy_brief",
    "build_incident_evidence_packs",
    "_attach_intelligence_panels",
    "_extend_briefing_panels",
)

_JI_ROUTES = (
    "/unified-infrastructure-context",
    "/daily-briefing",
    "/hybrid-ai-optimization",
    "/cascade-protection",
    "/wan-policy-brief",
    "/incident-evidence-packs",
)


def _load_upgrade():
    spec = importlib.util.spec_from_file_location(
        "upgrade_v238_ji_genrt", ROOT / "upgrades" / "upgrade-infraops-v238.py"
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _exec_flatten_ns(block: str) -> dict:
    mod_name = "v238_embed_ji_acceptance"
    module = types.ModuleType(mod_name)
    sys.modules[mod_name] = module
    ns = module.__dict__
    ns["__name__"] = mod_name
    ns["__file__"] = "<v238_infra_ji>"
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
    exec(compile(block, "<v238_infra_ji>", "exec"), ns, ns)
    return ns


class JiGeneratedRuntimeAcceptance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upgrade = _load_upgrade()
        cls.block = cls.upgrade._intelligent_infrastructure_modules()
        cls.ns = _exec_flatten_ns(cls.block)

    def test_01_flatten_embeds_ji_symbols_without_package_imports(self):
        self.assertNotIn("from resolver.", self.block)
        for sym in _JI_SYMBOLS:
            self.assertIn(f"def {sym}", self.block, msg=sym)
            self.assertIn(sym, self.ns)
            self.assertTrue(callable(self.ns[sym]))

    def test_02_patch_agent_injects_ji_routes(self):
        upgrade_text = (ROOT / "upgrades" / "upgrade-infraops-v238.py").read_text(encoding="utf-8")
        for route in _JI_ROUTES:
            self.assertIn(route, upgrade_text)
        agent = (
            "class Handler(BaseHTTPRequestHandler):\n"
            "    def respond(self,status,data,ctype='application/json'):\n"
            "        self.send_response(status);self.send_header('Content-Type',ctype);"
            "self.send_header('Cache-Control','no-store');"
            "self.send_header('X-Content-Type-Options','nosniff');"
            "self.end_headers();self.wfile.write(data.encode())\n"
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
        for route in (
            "/unified-infrastructure-context",
            "/daily-briefing",
            "/hybrid-ai-optimization",
            "/cascade-protection",
            "/wan-policy-brief",
        ):
            self.assertIn(f"if self.path.split('?',1)[0]=='{route}':", patched)
        self.assertIn("if self.path=='/cascade-protection':", patched)

    def test_03_starlink_failover_advisory_on_flatten(self):
        brief = self.ns["homepage_daily_brief"](
            incidents=[],
            wan=[{"name": "starlink", "ok": False}, {"name": "teltonika", "ok": True}],
            multiwan_snapshot={
                "preferred": "starlink",
                "paths": {
                    "starlink": {"role": "primary", "wan_status": "degraded"},
                    "teltonika": {"role": "backup", "wan_status": "healthy", "active": True},
                },
                "active": "teltonika",
            },
            now=time.time(),
        )
        self.assertEqual(brief["feature"], "JI-14")
        self.assertIn("JI-06", brief["features_extended"])
        self.assertIs(brief["structured"]["wan"]["overwrites_multiwan_v10"], False)
        self.assertIs(brief["execution_authorization"], False)
        wan = self.ns["wan_policy_brief"](
            probes=[{"name": "starlink", "ok": False}],
            multiwan_snapshot={
                "preferred": "starlink",
                "paths": {
                    "starlink": {"role": "primary", "wan_status": "degraded"},
                    "teltonika": {"role": "backup", "wan_status": "healthy", "active": True},
                },
                "active": "teltonika",
            },
        )
        self.assertEqual(wan["feature"], "JI-06")
        self.assertIs(wan["overwrites_multiwan_v10"], False)
        self.assertIs(wan["execution_authorization"], False)
        self.assertIs(wan["invented_data"], False)

    def test_04_dns_cascade_and_switch_blast_radius_on_flatten(self):
        deps = {
            "dns1": ["ccr"],
            "dns2": ["ccr"],
            "app": ["dns1", "dns2"],
            "wifi": ["app"],
        }
        dns = self.ns["cascade_protection_precheck"](
            target="dns1",
            dependencies=deps,
            critical=["dns1", "dns2"],
            management=["ccr"],
            recovery=["dns2"],
            management_verified=False,
            dns_peer_uncertain=True,
        )
        self.assertTrue(dns["blocked"])
        codes = {b["code"] for b in dns["blocks"]}
        self.assertTrue(codes.intersection({"blast_radius", "impact_policy_gate", "dns_peer_uncertain"}))

        switch = self.ns["cascade_protection_precheck"](
            target="crs328",
            dependencies={"ap1": ["crs328"], "ap2": ["crs328"]},
            critical=["crs328"],
            management=["crs328"],
            management_verified=True,
        )
        self.assertTrue(switch["blocked"])
        self.assertIn("JI-13", switch.get("features_extended") or [])

    def test_05_http200_and_emergency_stop_fail_closed_on_flatten(self):
        http = self.ns["cascade_protection_precheck"](
            target="app",
            dependencies={"app": ["dns1"]},
            critical=[],
            management=[],
            management_verified=True,
            plan_id="plan-http",
            expected_probes=["dns_ok", "app_ok"],
            observed_probes={"dns_ok": True, "app_ok": False},
            http_status_ok=True,
        )
        self.assertTrue(http["blocked"])
        codes = {b["code"] for b in http["blocks"]}
        self.assertIn("http_200_insufficient", codes)
        self.assertIs(http["http_200_is_not_verification"], True)

        stop = self.ns["cascade_protection_precheck"](
            emergency_stop=True,
            conflicting_plans=[{"id": "a"}, {"id": "b"}],
        )
        self.assertTrue(stop["blocked"])
        stop_codes = {b["code"] for b in stop["blocks"]}
        self.assertIn("emergency_stop", stop_codes)
        self.assertIn("conflicting_plans", stop_codes)

    def test_06_grafana_down_and_cloud_ai_deterministic_on_flatten(self):
        grafana = self.ns["cascade_protection_precheck"](grafana_available=False)
        self.assertTrue(grafana["blocked"])
        self.assertIs(grafana["grafana_unavailable_means_healthy"], False)

        ai = self.ns["hybrid_ai_optimization"](
            health_probes={"backends": {"cloud": {"status": "down"}, "local": {"status": "down"}}},
            cloud_configured=True,
            local_configured=True,
        )
        self.assertEqual(ai["feature"], "JI-12")
        self.assertEqual(ai["fallback"], "deterministic")
        self.assertIs(ai["dual_budget_fork"], False)
        self.assertEqual(ai["learning_policy"]["expands_permissions"], False)

    def test_07_context_and_briefing_panels_on_flatten(self):
        ctx = self.ns["unified_infrastructure_context"](now=time.time())
        self.assertEqual(ctx["feature"], "JI-01")
        for feature in ("JI-02", "JI-03", "JI-07", "JI-08"):
            self.assertIn(feature, ctx["features_extended"])
        self.assertIs(ctx["intelligence"]["parallel_authorities"], False)
        self.assertIs(ctx["grafana_unavailable_means_healthy"], False)

        brief = self.ns["homepage_daily_brief"](incidents=[], now=time.time())
        for feature in ("JI-04", "JI-05", "JI-06", "JI-09", "JI-10"):
            self.assertIn(feature, brief["features_extended"])
        self.assertEqual(brief["ji_contract"], "ux19_ji_shared_v1")

        packs = self.ns["build_incident_evidence_packs"]([], now=time.time())
        self.assertEqual(packs["contract"], "ux19_ji_shared_v1")


if __name__ == "__main__":
    unittest.main()
