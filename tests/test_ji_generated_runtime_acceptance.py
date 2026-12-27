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
    "local_model_registry_snapshot",
    "model_registry_request",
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
    "/model-registry",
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
        from tests.helpers.v238_patch_agent_stub import minimal_agent_for_patch

        patched = self.upgrade.patch_agent(minimal_agent_for_patch())
        for route in (
            "/unified-infrastructure-context",
            "/daily-briefing",
            "/hybrid-ai-optimization",
            "/model-registry",
            "/cascade-protection",
            "/wan-policy-brief",
        ):
            self.assertIn(f"if self.path.split('?',1)[0]=='{route}':", patched)
        self.assertIn("if self.path=='/cascade-protection':", patched)

    def test_03_generated_runtime_contains_registry_metrics_and_transport_selection(self):
        from unittest.mock import MagicMock

        self.assertTrue(callable(self.ns['model_registry_metrics']))
        self.assertTrue(callable(self.ns['eligible_replacement_for_inference']))
        runtime_source=(ROOT / "resolver" / "runtime.py").read_text(encoding="utf-8")
        self.assertIn("eligible_replacement_for_inference", runtime_source)
        self.assertIn("transport.openai_compatible(provider_kind, config, local_prompt)", runtime_source)
        opener = MagicMock()
        opener.supports_no_redirects = True
        opener.supports_pinned_local_endpoints = True
        response = opener.open.return_value.__enter__.return_value
        response.read.return_value = b'{"model":"accepted-model","choices":[{"finish_reason":"stop","message":{"content":"advice"}}]}'
        response.status = 200
        response.headers = {}
        transport = self.ns['HttpProviderTransport'](opener=opener)
        config = self.ns['ProviderTransportConfig']('accepted-model', endpoint='http://127.0.0.1:11434/v1')
        self.assertEqual(transport.openai_compatible('openai_compat', config, 'evidence').text, 'advice')
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url, 'http://127.0.0.1:11434/v1/chat/completions')
        self.assertEqual(json.loads(request.data)['model'], 'accepted-model')

    def test_04_starlink_failover_advisory_on_flatten(self):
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
        # P2-A: no verification probes → JI-13 not claimed as ran.
        self.assertNotIn("JI-13", switch.get("features_extended") or [])
        ji13 = next(
            (r for r in (switch.get("feature_runs") or []) if r.get("id") == "JI-13"),
            None,
        )
        self.assertIsNotNone(ji13)
        self.assertIs(ji13["ran"], False)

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

    def test_05b_get_without_target_incomplete_precheck_on_flatten(self):
        out = self.ns["cascade_protection_precheck"]()
        self.assertFalse(out["allowed"])
        self.assertIn("incomplete_precheck", {b["code"] for b in out["blocks"]})
        self.assertEqual(out["recovery_recommendation"], "halt_cascade_sensitive_actions")
        self.assertIs(out["execution_authorization"], False)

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
        # P2-A: no database → panels unavailable; IDs must not appear as ran.
        for feature in ("JI-02", "JI-03", "JI-07", "JI-08"):
            self.assertNotIn(feature, ctx.get("features_extended") or [])
        runs = {r["id"]: r for r in (ctx.get("feature_runs") or [])}
        for feature in ("JI-02", "JI-03", "JI-07", "JI-08"):
            self.assertIn(feature, runs)
            self.assertIs(runs[feature]["ran"], False)
            self.assertIs(runs[feature]["unavailable"], True)
        self.assertIs(ctx["intelligence"]["parallel_authorities"], False)
        self.assertIs(ctx["grafana_unavailable_means_healthy"], False)

        brief = self.ns["homepage_daily_brief"](incidents=[], now=time.time())
        brief_runs = {r["id"]: r for r in (brief.get("feature_runs") or [])}
        for feature in ("JI-04", "JI-05", "JI-06", "JI-09", "JI-10"):
            self.assertIn(feature, brief_runs)
        # Without packs/capacity/twin DB, only JI-06 (wan brief) is expected to have ran.
        self.assertIn("JI-06", brief.get("features_extended") or [])
        self.assertNotIn("JI-04", brief.get("features_extended") or [])
        self.assertEqual(brief["ji_contract"], "ux19_ji_shared_v1")

        packs = self.ns["build_incident_evidence_packs"]([], now=time.time())
        self.assertEqual(packs["contract"], "ux19_ji_shared_v1")

    def test_07b_verification_run_stamps_ji13_on_flatten(self):
        cascade = self.ns["cascade_protection_precheck"](
            plan_id="p1",
            expected_probes=["x"],
            observed_probes={"x": "ok"},
        )
        self.assertIn("JI-13", cascade.get("features_extended") or [])
        self.assertNotIn("JI-11", cascade.get("features_extended") or [])


if __name__ == "__main__":
    unittest.main()
