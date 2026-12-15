"""JARVIS 3.0 P2-H — generated-runtime validation (not source-package-only).

Proves Phase 2 domain/policy symbols survive v238 flatten, initialize, and
participate in DI/composition without physical writes. Exercises the same
intelligent-infrastructure embed used by NUC-bound agents.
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

_FLATTEN_DEFS = (
    "capability_stamp",
    "features_extended_from_runs",
    "infrastructure_event",
    "project_grafana_pack",
    "EventStorePort",
    "evaluate_advisory",
    "evaluate_and_enforce",
    "EnforcementRequest",
    "PolicyDecision",
    "DecisionContext",
    "unified_infrastructure_context",
    "cascade_protection_precheck",
)


def _load_upgrade():
    spec = importlib.util.spec_from_file_location(
        "upgrade_v238_p2h", ROOT / "upgrades" / "upgrade-infraops-v238.py"
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _exec_flatten_ns(block: str) -> dict:
    mod_name = "v238_embed_p2h_validation"
    module = types.ModuleType(mod_name)
    sys.modules[mod_name] = module
    ns = module.__dict__
    ns["__name__"] = mod_name
    ns["__file__"] = "<v238_infra_p2h>"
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
    exec(compile(block, "<v238_infra_p2h>", "exec"), ns, ns)
    return ns


class P2HGeneratedRuntimeValidation(unittest.TestCase):
    """Imports, init, DI, and policy symbols on generated flatten — not source-only."""

    @classmethod
    def setUpClass(cls):
        cls.upgrade = _load_upgrade()
        cls.block = cls.upgrade._intelligent_infrastructure_modules()
        cls.ns = _exec_flatten_ns(cls.block)

    def test_01_flatten_has_no_package_imports(self):
        self.assertNotIn("from resolver.", self.block)
        self.assertNotIn("from .", self.block)

    def test_02_p2_symbols_present_after_flatten(self):
        for sym in _FLATTEN_DEFS:
            with self.subTest(sym=sym):
                self.assertTrue(
                    f"def {sym}" in self.block or f"class {sym}" in self.block,
                    msg=f"missing definition text for {sym}",
                )
                self.assertIn(sym, self.ns, msg=f"symbol not bound after exec: {sym}")

    def test_03_capability_and_event_init(self):
        stamp = self.ns["capability_stamp"](
            [{"id": "JI-01", "ran": True, "unavailable": None}]
        )
        self.assertEqual(stamp["features_extended"], ["JI-01"])
        feats = self.ns["features_extended_from_runs"](
            [{"id": "JI-01", "ran": True}, {"id": "JI-99", "ran": False}]
        )
        self.assertEqual(feats, ["JI-01"])

        event = self.ns["infrastructure_event"](
            type="observation",
            source="p2h-test",
            subject="hermetic",
            observed_at=time.time(),
            evidence_class="synthetic",
            authority="none",
        )
        self.assertEqual(event.get("authority"), "none")
        self.assertEqual(event.get("type"), "observation")
        self.assertIn("event_id", event)

    def test_04_policy_evaluate_and_enforce_fail_closed(self):
        self.assertTrue(callable(self.ns["evaluate_advisory"]))
        self.assertTrue(callable(self.ns["evaluate_and_enforce"]))

        decision = self.ns["evaluate_advisory"](
            self.ns["DecisionContext"](
                operating_mode="shadow",
                emergency_stop=True,
            )
        )
        self.assertFalse(decision.allow_recommendation)
        self.assertFalse(decision.allow_physical)
        self.assertEqual(decision.halt_reason, "emergency_stop")

        req = self.ns["EnforcementRequest"](
            intent="mutate",
            operating_mode="shadow",
            emergency_stop=False,
            unified_stop_active=False,
            freeze_intact=True,
            physical_writes_requested=True,
            evidence_age_seconds=1.0,
            budget_remaining=1.0,
            in_maintenance_window=True,
            device_authorized=True,
            action_authorized=True,
            blast_radius_ok=True,
            enrollment_ok=True,
            fencing_ok=True,
            path_kind="primary",
        )
        enforced = self.ns["evaluate_and_enforce"](req)
        self.assertFalse(enforced.allow)
        self.assertEqual(enforced.halt_reason, "physical_writes_forbidden")
        self.assertFalse(enforced.allow_physical)

    def test_05_di_composition_root_denies_physical_writes(self):
        """Package-native DI (remount path) — physical writes stay forbidden."""
        from resolver.application.orchestration.composition import build_runtime_ports
        from resolver.bootstrap.phase2_wiring import wire_phase2_runtime_ports

        with self.assertRaises(RuntimeError):
            build_runtime_ports(allow_physical_writes=True)

        ports = wire_phase2_runtime_ports()
        self.assertFalse(ports.allow_physical_writes)
        self.assertTrue(callable(ports.enforce))
        decision = ports.enforce(
            {
                "intent": "mutate",
                "operating_mode": "full",
                "emergency_stop": False,
                "unified_stop_active": False,
                "freeze_intact": True,
                "physical_writes_requested": True,
                "evidence_age_seconds": 1.0,
                "budget_remaining": 1.0,
                "in_maintenance_window": True,
                "device_authorized": True,
                "action_authorized": True,
                "blast_radius_ok": True,
                "enrollment_ok": True,
                "fencing_ok": True,
                "path_kind": "primary",
            }
        )
        self.assertFalse(decision.allow)
        self.assertEqual(decision.halt_reason, "physical_writes_forbidden")

    def test_06_event_store_port_protocol_present(self):
        port = self.ns.get("EventStorePort")
        self.assertIsNotNone(port)
        for meth in ("append", "get", "list_since", "rebuild_projection"):
            self.assertTrue(hasattr(port, meth), msg=meth)

    def test_07_patch_agent_embeds_p2_policy_surface(self):
        from tests.helpers.v238_patch_agent_stub import minimal_agent_for_patch

        patched = self.upgrade.patch_agent(minimal_agent_for_patch())
        self.assertIn("def evaluate_and_enforce", patched)
        self.assertIn("def capability_stamp", patched)
        self.assertIn("class EventStorePort", patched)
        digest = hashlib.sha256(patched.encode("utf-8")).hexdigest()
        self.assertEqual(len(digest), 64)
        # Tip-generated patch must not silently equal Exact freeze agent digest.
        self.assertNotEqual(
            digest,
            "b838674e5111924ab5410c0714eee25f1b9e6231a1be415108ff5cdc6150ba0a",
        )


if __name__ == "__main__":
    unittest.main()
