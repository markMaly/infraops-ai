"""BUG-FR-028…039 must hold on the flattened V2.38 embed (generated runtime), not only package imports."""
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
import typing
import unittest
import urllib
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]


def _load_upgrade():
    spec = importlib.util.spec_from_file_location(
        "upgrade_v238_genrt", ROOT / "upgrades" / "upgrade-infraops-v238.py"
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _exec_flatten_ns(block: str) -> dict:
    # Dataclass processing requires the fake module to exist in sys.modules.
    import types

    mod_name = "v238_embed_genrt"
    module = types.ModuleType(mod_name)
    sys.modules[mod_name] = module
    ns = module.__dict__
    ns["__name__"] = mod_name
    ns["__file__"] = "<v238_infra_genrt>"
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
    exec(compile(block, "<v238_infra_genrt>", "exec"), ns, ns)
    return ns


class BugFr028039GeneratedRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upgrade = _load_upgrade()
        cls.block = cls.upgrade._intelligent_infrastructure_modules()
        cls.ns = _exec_flatten_ns(cls.block)

    def test_embed_executes_without_nameerror(self):
        self.assertIn("RfcSnmpV3Transport", self.ns)
        self.assertIn("MikrotikRestTransport", self.ns)
        self.assertIn("discovery_live_collectors", self.ns)
        self.assertNotIn('b"ISv3"', self.block)
        self.assertNotIn("snmpv3_pack_get", self.block)

    def test_fr033_default_port_161(self):
        self.assertEqual(self.ns["SNMP_DEFAULT_PORT"], 161)

    def test_fr037_mbps_only_helper(self):
        fn = self.ns["speed_mbps_from_if_mib"]
        self.assertEqual(fn(if_high_speed=1000), 1000.0)
        self.assertEqual(fn(if_speed_bps=100_000_000), 100.0)
        self.assertEqual(fn(if_high_speed=10, if_speed_bps=1_000_000_000), 10.0)
        self.assertIsNone(fn(if_high_speed=None, if_speed_bps=None))
        # BUG-FR-040
        self.assertEqual(fn(if_high_speed=0, if_speed_bps=100_000_000), 100.0)

    def test_fr028_mtu_not_aliased_as_speed_in_embed(self):
        # IF-MIB collector path must keep mtu separate from speed_mbps wording.
        self.assertIn("speed_mbps", self.block)
        self.assertIn("mtu", self.block)
        lowered = self.block.lower()
        self.assertIn("never treat", lowered)
        self.assertIn("mtu", lowered)
        # Stronger: no assignment of actual-mtu into speed keys in collectors embed.
        self.assertNotRegex(
            self.block,
            r"speed_mbps\s*=\s*.*actual[-_]?mtu",
            msg="MTU must not be assigned as speed_mbps",
        )

    def test_fr039_nosuch_detector_on_embed(self):
        fn = self.ns["_is_snmp_exception_value"]
        self.assertEqual(fn("NoSuchObject"), "NoSuchObject")
        self.assertEqual(fn("No Such Instance"), "NoSuchInstance")
        self.assertEqual(fn("endOfMibView"), "endOfMibView")
        self.assertIsNone(fn("crs326.local"))

    def test_fr036_session_reuse_bounds_in_transport(self):
        cls = self.ns["RfcSnmpV3Transport"]
        # Dataclass fields: dedicated loop + walk/bulk caps.
        field_names = {f.name for f in dataclasses.fields(cls)}
        self.assertIn("deadline_seconds", field_names)
        self.assertIn("max_bulk_repetitions", field_names)
        self.assertIn("max_walk_rows", field_names)
        self.assertIn("wait_for", self.block)
        self.assertIn("max_walk_rows", self.block)
        # Persistent engine/loop markers from BUG-FR-036 implementation.
        self.assertTrue(
            "_loop" in self.block or "new_event_loop" in self.block,
            msg="expected dedicated asyncio loop for SNMP session reuse",
        )

    def test_fr038_mikrotik_soft_skip_404_only(self):
        self.assertIn('str(exc) == "mikrotik_http:404"', self.block)
        # Soft-skip comment must name 401/403/5xx as not swallowed.
        self.assertIn("401/403", self.block)
        self.assertIn("5xx", self.block)

    def test_fr032_legacy_keys_refused_in_enrollment_parser(self):
        payload = json.dumps(
            [
                {
                    "device_id": "sw1",
                    "site": "bernolakovo",
                    "transport": "snmpv3",
                    "host": "127.0.0.1",
                    "snmp": {
                        "user": "monitor",
                        "auth_key": "deadbeef",
                        "priv_key": "cafebabe",
                        "auth_passphrase": "authpass1",
                        "priv_passphrase": "privpass1",
                    },
                }
            ]
        )
        with mock.patch.dict(os.environ, {"INFRAOPS_NETWORK_COLLECTORS_JSON": payload}):
            rows = self.ns["load_collector_targets"]()
        # Legacy keys present → SNMP credentials not enrolled (target dropped or snmp None).
        self.assertTrue(
            rows == [] or all(getattr(t, "snmp", None) is None for t in rows),
            msg=f"legacy auth_key/priv_key must not enroll USM: {rows!r}",
        )

    def test_fr029_030_inject_never_live_in_embed(self):
        self.assertIn("TEST_INJECT", self.block)
        self.assertIn("invented_data", self.block)
        self.assertIn("live_production_evidence", self.block)
        guard = self.ns["_force_non_live"]
        evidence = {
            "live_production_evidence": True,
            "live_fleet": True,
            "invented_data": True,
            "status": "verified",
        }
        guarded = guard(dict(evidence))
        self.assertIs(guarded.get("live_production_evidence"), False)
        self.assertIs(guarded.get("live_fleet"), False)
        self.assertTrue(str(guarded.get("_provenance") or "").startswith("synthetic"))

    def test_fr035_https_policy_markers_in_embed(self):
        self.assertIn("allow_insecure_http_test", self.block)
        self.assertIn("MikrotikRestTransport", self.block)
        # Production path requires HTTPS markers.
        self.assertTrue("https" in self.block.lower())

    def test_fr040_if_high_speed_zero_falls_back_on_embed(self):
        fn = self.ns["speed_mbps_from_if_mib"]
        self.assertEqual(fn(if_high_speed=0, if_speed_bps=100_000_000), 100.0)
        self.assertEqual(fn(if_high_speed=None, if_speed_bps=100_000_000), 100.0)

    def test_fr045_bare_numeric_bps_heuristic_on_embed(self):
        fn = self.ns["parse_link_speed_mbps"]
        self.assertEqual(fn(1_000_000_000), 1000.0)
        self.assertEqual(fn("1000000000"), 1000.0)
        self.assertEqual(fn(1000), 1000.0)

    def test_fr046_047_session_reuse_and_deadline_reset_on_embed(self):
        cls = self.ns["RfcSnmpV3Transport"]
        self.assertIn("_begin_operation", self.block)
        self.assertIn("_session_used", self.block)
        transport = cls(
            host="127.0.0.1",
            port=161,
            creds=self.ns["SnmpV3Credentials"]("u", "authpass1", "privpass1"),
            deadline_seconds=0.8,
        )
        transport._begin_operation()
        first = transport._deadline_mono
        time.sleep(0.02)
        transport._begin_operation()
        self.assertGreater(transport._deadline_mono, first)
        transport.close()

    def test_fr048_hollow_snmpv3_not_enrolled_on_embed(self):
        payload = json.dumps(
            [
                {
                    "device_id": "sw1",
                    "site": "bernolakovo",
                    "transport": "snmpv3",
                    "host": "127.0.0.1",
                    "snmp": {"user": "monitor", "auth_key": "deadbeef", "priv_key": "cafebabe"},
                }
            ]
        )
        with mock.patch.dict(os.environ, {"INFRAOPS_NETWORK_COLLECTORS_JSON": payload}):
            rows = self.ns["load_collector_targets"]()
        self.assertEqual(rows, [])

    def test_fr049_client_observations_invented_and_persist_refused_on_embed(self):
        discovery = self.ns["discover_from_observations"](
            [{"mac": "00:11:22:33:44:55", "hostname": "probe"}]
        )
        self.assertTrue(discovery.get("invented_data"))
        # Invent refuse returns before opening SQLite — any path is fine.
        refused = self.ns["persist_discovery_inventory"](":memory:", discovery)
        self.assertEqual(refused.get("status"), "refused_invented")
        self.assertEqual(refused.get("stored"), 0)


if __name__ == "__main__":
    unittest.main()
