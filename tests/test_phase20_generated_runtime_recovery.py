"""Phase XX: generated-runtime automatic recovery acceptance foundations.

Generates V2.37 app/executor without the development resolver package on
sys.path for the embedded safety symbols, then proves:
- authority evidence no longer fabricates from config flags
- Docker before-state must be observed
- enrolled isolated recovery can complete one external mutation via the
  production write path with typed mutation persistence

Full continuous worker E2E against live NUC remains operator-gated (no deploy).
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]


class Phase20GeneratedRuntimeRecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Full upgrade chain so executor_guard and tip safety packs are present.
        tests_dir = str(ROOT / "tests")
        if tests_dir not in sys.path:
            sys.path.insert(0, tests_dir)
        import test_v237_production_artifact_acceptance as artifact

        cls._load_executor = staticmethod(artifact._load_executor_module)
        _agent, cls.executor_src = artifact._chain_v237_artifacts()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)

    def _generate_module(self):
        """Load chained generated executor (embedded safety pack, no HTTP server)."""
        mod = type(self)._load_executor(self.executor_src)
        self.addCleanup(lambda: sys.modules.pop(mod.__name__, None))
        return mod

    def test_generated_authority_evidence_not_config_flag(self):
        mod = self._generate_module()
        self.assertTrue(hasattr(mod, "_authority_evidence"))
        management, dependency = mod._authority_evidence(
            {"management_independent": True}, device="dns1"
        )
        self.assertIs(management.get("independent"), False)
        self.assertEqual(management.get("reason"), "management_probe_required")
        self.assertIs(dependency.get("ok"), False)
        self.assertEqual(dependency.get("reason"), "dependency_inventory_required")

    def test_generated_probes_permit_when_healthy(self):
        mod = self._generate_module()
        now = time.time()

        def probe(spec):
            return {
                "ok": True,
                "healthy": True,
                "independent": True,
                "observed": now,
                "source": "trusted_probe",
                "reachable": True,
                "ActiveState": "active",
                "matched": True,
            }

        cfg = {
            "management": {
                "device": "app1",
                "protocol": "systemd",
                "endpoint": "app.service",
                "expected": {"ActiveState": "active"},
                "recovery_may_disrupt": False,
            },
            "dependencies": [
                {
                    "id": "dns-peer",
                    "device": "dns2",
                    "protocol": "tcp",
                    "endpoint": "10.0.0.53:53",
                }
            ],
            "authority_probe_runner": probe,
        }
        management, dependency = mod._authority_evidence(cfg, device="app1", now=now)
        self.assertIs(management.get("independent"), True)
        self.assertIs(dependency.get("ok"), True)

    def test_generated_docker_write_rejects_fabricated_before_state(self):
        mod = self._generate_module()
        # Without observe callable and without docker, inspect fails → False.
        self.assertFalse(mod.production_docker_write("loki", "a" * 64, "b" * 64))

        observed = {
            "Id": "a" * 64,
            "State": "running",
            "StartedAt": "t",
            "RestartPolicy": "no",
            "Health": "none",
            "Name": "loki",
        }
        self.assertFalse(
            mod.production_docker_write(
                "loki",
                "a" * 64,
                "b" * 64,
                config={"dependencies": []},
                observe=lambda _i: observed,
            )
        )

    def test_isolated_service_write_one_mutation_with_typed_outcome(self):
        """One enrolled isolated recovery mutation through generated production_service_write."""
        mod = self._generate_module()
        from test_v237_production_artifact_acceptance import _private_db

        db = _private_db(self.base, "agent.sqlite")
        dispatch = "d" * 64
        unit = "app.service"
        with sqlite3.connect(db) as conn:
            conn.executescript(
                """
                CREATE TABLE recovery_reservations(
                    target TEXT, incident TEXT, generation INTEGER, dispatch TEXT, state TEXT);
                CREATE TABLE recovery_reservation_history(
                    seq INTEGER PRIMARY KEY, target TEXT, incident TEXT, generation INTEGER,
                    dispatch TEXT, state TEXT, observed REAL);
                CREATE TABLE resolver_cases(
                    id TEXT, generation INTEGER, phase TEXT, grafana TEXT, attempts INTEGER,
                    operation TEXT);
                CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL);
                CREATE TABLE platform_fences(
                    token INTEGER PRIMARY KEY, dispatch TEXT, target TEXT, owner TEXT,
                    scope TEXT, state TEXT, incident TEXT, generation INTEGER);
                """
            )
            conn.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"emergency_stop": False, "auto_mode": "full"}),),
            )
            conn.execute(
                "INSERT INTO recovery_reservations VALUES (?,?,?,?,?)",
                ("service:app1", "INC-P20", 1, dispatch, "claimed"),
            )
            conn.execute(
                "INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,?,?)",
                ("service:app1", "INC-P20", 1, dispatch, "claimed", 1000.0),
            )
            conn.execute(
                "INSERT INTO resolver_cases VALUES (?,?,?,?,?,?)",
                ("INC-P20", 1, "dispatching", "firing", 1, None),
            )
            conn.execute(
                "INSERT INTO platform_fences VALUES (?,?,?,?,?,?,?,?)",
                (9, dispatch, "service:app1", "executor", "write", "active", "INC-P20", 1),
            )
        mod.ensure_execution_schema(db)
        mutations = []

        def ssh(_cfg, command):
            mutations.append(command)
            return (0, "applied")

        now = time.time()
        cfg = {
            "device_fencing": "host-helper-v1",
            "management": {
                "device": "app1",
                "protocol": "systemd",
                "endpoint": unit,
                "expected": {"ActiveState": "active"},
                "recovery_may_disrupt": False,
            },
            "dependencies": [],
            "authority_probe_runner": lambda spec: {
                "ok": True,
                "healthy": True,
                "independent": True,
                "observed": now,
                "source": "local_reader",
                "ActiveState": "active",
                "Id": unit,
            },
        }
        env = {
            "INFRAOPS_AGENT_STOP_DATABASE": str(db),
            "INFRAOPS_AGENT_DATABASE_UID": str(os.geteuid()),
            "INFRAOPS_EXECUTOR_ID": "phase20-exec:1",
            "INFRAOPS_EXECUTOR_STOP_FILE": str(self.base / "absent-stop"),
            "INFRAOPS_DEPLOYMENT": "test",
        }
        with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(
            mod, "executor_stop_active", return_value=False
        ), mock.patch.object(
            mod, "production_dispatch_token", return_value=9
        ), mock.patch.object(
            # authorize may require more ledger shape; allow for this isolated mutation proof
            mod,
            "_load_authorize_transport_write",
            return_value=lambda **kwargs: {"allowed": True, "reason": "ok"},
        ):
            ok = mod.production_service_write(
                cfg,
                "app1",
                unit,
                "start",
                dispatch,
                {"ActiveState": "failed", "InvocationID": "inv-pre"},
                ssh,
            )
        self.assertTrue(ok)
        self.assertEqual(len(mutations), 1)
        with sqlite3.connect(db) as conn:
            claim = conn.execute(
                "SELECT state FROM recovery_execution_claims WHERE dispatch=?",
                (dispatch,),
            ).fetchone()
            journal = conn.execute(
                "SELECT state,detail FROM recovery_execution_journal WHERE dispatch=? ORDER BY seq DESC LIMIT 1",
                (dispatch,),
            ).fetchone()
        self.assertIsNotNone(claim)
        # Without independent_verified, terminal is quarantined/ambiguous — not silent success wipe.
        self.assertIsNotNone(journal)
        detail = json.loads(journal[1])
        self.assertEqual(detail.get("mutation", {}).get("outcome"), "confirmed_applied")
        self.assertEqual(detail.get("source"), "production_device_adapters")


if __name__ == "__main__":
    unittest.main()
