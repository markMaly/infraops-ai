"""Generated-runtime automatic recovery acceptance foundations.

Generates V2.37 app/executor without the development resolver package on
sys.path for the embedded safety symbols, then proves:
- authority evidence no longer fabricates from config flags
- Docker before-state must be observed
- enrolled isolated recovery can complete one external mutation via the
  production write path with typed mutation persistence
- optional enrollment gate blocks until local acceptance enrolls
- PRODUCTION_* registries stay empty (no Mode 1 / multi-step fill)

Full continuous worker E2E against live NUC remains operator-gated (no deploy).
"""
from __future__ import annotations

from contextlib import closing
import json
import os
import sqlite3
import sys
import tempfile
import time
import types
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
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)

    def _generate_module(self):
        """Load chained generated executor (embedded safety pack, no HTTP server)."""
        mod = type(self)._load_executor(self.executor_src)
        self.addCleanup(lambda: sys.modules.pop(mod.__name__, None))
        return mod

    def _seed_reservation(
        self,
        db: Path,
        *,
        dispatch: str,
        target: str,
        incident: str = "INC-P20",
        fence_token: int = 9,
    ):
        with closing(sqlite3.connect(db)) as conn, conn:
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
                (target, incident, 1, dispatch, "claimed"),
            )
            conn.execute(
                "INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,?,?)",
                (target, incident, 1, dispatch, "claimed", 1000.0),
            )
            conn.execute(
                "INSERT INTO resolver_cases VALUES (?,?,?,?,?,?)",
                (incident, 1, "dispatching", "firing", 1, None),
            )
            conn.execute(
                "INSERT INTO platform_fences VALUES (?,?,?,?,?,?,?,?)",
                (fence_token, dispatch, target, "executor", "write", "active", incident, 1),
            )

    def _authority_cfg(self, *, device: str, unit: str | None = None, now: float | None = None, **extra):
        stamp = time.time() if now is None else now
        endpoint = unit or f"{device}.service"
        cfg = {
            "device_fencing": "host-helper-v1",
            "management": {
                "device": device,
                "protocol": "systemd",
                "endpoint": endpoint,
                "expected": {"ActiveState": "active"},
                "recovery_may_disrupt": False,
            },
            "dependencies": [],
            "dependencies_declared_empty": True,
            "authority_probe_runner": lambda spec: {
                "ok": True,
                "healthy": True,
                "independent": True,
                "observed": stamp,
                "source": "local_reader",
                "ActiveState": "active",
                "Id": endpoint,
            },
        }
        cfg.update(extra)
        return cfg

    def _enroll_service(self, mod, enroll_db: Path, *, device: str, unit: str, release: str, artifact: str):
        digest = mod.computed_contract_digest("systemd-enrolled-start", "v1")
        now = time.time()
        accept = self.base / f"accept-{device}.json"
        accept.write_text(
            json.dumps(
                {
                    "accepted": True,
                    "target": "systemd-enrolled-start",
                    "contract_version": "v1",
                    "release_commit_sha": release,
                    "artifact_sha256": artifact,
                    "device_id": device,
                    "resource_id": unit,
                    "operation": "start",
                    "operator": "ops@example.com",
                    "accepted_at": now - 5,
                    "expires_at": now + 3600,
                    "test_evidence": {
                        "verified": True,
                        "suite": "phase20",
                        "observed_at": now - 1,
                        "operator": "ops@example.com",
                    },
                    "contract_sha256": digest,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(accept, 0o600)
        enrolled = mod.enroll(
            enrollment_database=str(enroll_db),
            acceptance_path=str(accept.resolve()),
            expected_release_commit_sha=release,
            expected_artifact_sha256=artifact,
            expected_device_id=device,
            expected_resource_id=unit,
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(enrolled.get("status"), "enrolled", enrolled)
        return digest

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
                config={"dependencies": [], "dependencies_declared_empty": True},
                observe=lambda _i: observed,
            )
        )

    def test_production_registries_remain_empty(self):
        """Mode 1 / multi-step production registries stay empty until operator acceptance."""
        from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
        from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS

        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})
        mod = self._generate_module()
        # Flattened enrollment pack must not invent production adapters.
        self.assertEqual(getattr(mod, "PRODUCTION_ROLLBACK_ADAPTERS", {}), {})
        self.assertEqual(getattr(mod, "PRODUCTION_MULTI_STEP_PLANS", {}), {})

    @unittest.skipIf(os.name == "nt", "requires POSIX UID and mode-bit trust; mandatory on Linux")
    def test_isolated_service_write_one_mutation_with_typed_outcome(self):
        """Autonomous recovery sequence: reservation → claim → one typed mutation (no decide RPC)."""
        mod = self._generate_module()
        from test_v237_production_artifact_acceptance import _private_db

        db = _private_db(self.base, "agent.sqlite")
        enroll_db = _private_db(self.base, "enroll.sqlite")
        dispatch = "d" * 64
        unit = "app.service"
        release = "1" * 40
        artifact = "2" * 64
        digest = self._enroll_service(
            mod, enroll_db, device="app1", unit=unit, release=release, artifact=artifact
        )
        self._seed_reservation(db, dispatch=dispatch, target="service:app1")
        mod.ensure_execution_schema(db)
        mutations = []

        def ssh(_cfg, command):
            mutations.append(command)
            return (0, "applied")

        cfg = self._authority_cfg(
            device="app1",
            unit=unit,
            enrollment_database=str(enroll_db),
            enrollment_target="systemd-enrolled-start",
            enrollment_version="v1",
            release_commit_sha=release,
            contract_sha256=digest,
            artifact_sha256=artifact,
        )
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
        # Applied without independent verify is not API success.
        self.assertFalse(ok)
        self.assertEqual(len(mutations), 1)
        with closing(sqlite3.connect(db)) as conn, conn:
            claim = conn.execute(
                "SELECT state FROM recovery_execution_claims WHERE dispatch=?",
                (dispatch,),
            ).fetchone()
            journal = conn.execute(
                "SELECT state,detail FROM recovery_execution_journal WHERE dispatch=? ORDER BY seq DESC LIMIT 1",
                (dispatch,),
            ).fetchone()
        self.assertIsNotNone(claim)
        self.assertEqual(claim[0], "quarantined")
        # Without independent_verified, terminal is quarantined/ambiguous — not silent success wipe.
        self.assertIsNotNone(journal)
        detail = json.loads(journal[1])
        self.assertEqual(detail.get("mutation", {}).get("outcome"), "confirmed_applied")
        self.assertEqual(detail.get("source"), "production_device_adapters")
        self.assertEqual(detail.get("outcome"), "ambiguous_mutation")

    @unittest.skipIf(os.name == "nt", "requires POSIX UID and mode-bit trust; mandatory on Linux")
    def test_enrollment_gate_blocks_until_local_enroll(self):
        """enrollment_database gate: empty enroll DB blocks; local enroll permits one write."""
        mod = self._generate_module()
        from test_v237_production_artifact_acceptance import _private_db

        db = _private_db(self.base, "agent.sqlite")
        enroll_db = _private_db(self.base, "enroll.sqlite")
        dispatch = "e" * 64
        unit = "app.service"
        self._seed_reservation(db, dispatch=dispatch, target="service:app1", fence_token=11)
        mod.ensure_execution_schema(db)

        digest = mod.computed_contract_digest("systemd-enrolled-start", "v1")
        self.assertIsInstance(digest, str)
        release = "1" * 40
        artifact = "2" * 64
        now = time.time()
        accept = self.base / "accept.json"
        accept.write_text(
            json.dumps(
                {
                    "accepted": True,
                    "target": "systemd-enrolled-start",
                    "contract_version": "v1",
                    "release_commit_sha": release,
                    "artifact_sha256": artifact,
                    "device_id": "app1",
                    "resource_id": unit,
                    "operation": "start",
                    "operator": "ops@example.com",
                    "accepted_at": now - 5,
                    "expires_at": now + 3600,
                    "test_evidence": {
                        "verified": True,
                        "suite": "phase20",
                        "observed_at": now - 1,
                        "operator": "ops@example.com",
                    },
                    "contract_sha256": digest,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(accept, 0o600)

        mutations = []

        def ssh(_cfg, command):
            mutations.append(command)
            return (0, "applied")

        cfg = self._authority_cfg(
            device="app1",
            unit=unit,
            enrollment_database=str(enroll_db),
            enrollment_target="systemd-enrolled-start",
            enrollment_version="v1",
            release_commit_sha=release,
            contract_sha256=digest,
        )
        env = {
            "INFRAOPS_AGENT_STOP_DATABASE": str(db),
            "INFRAOPS_AGENT_DATABASE_UID": str(os.geteuid()),
            "INFRAOPS_EXECUTOR_ID": "phase20-enroll:1",
            "INFRAOPS_EXECUTOR_STOP_FILE": str(self.base / "absent-stop"),
            "INFRAOPS_DEPLOYMENT": "test",
        }
        patches = (
            mock.patch.dict(os.environ, env, clear=False),
            mock.patch.object(mod, "executor_stop_active", return_value=False),
            mock.patch.object(mod, "production_dispatch_token", return_value=11),
            mock.patch.object(
                mod,
                "_load_authorize_transport_write",
                return_value=lambda **kwargs: {"allowed": True, "reason": "ok"},
            ),
        )
        with patches[0], patches[1], patches[2], patches[3]:
            # Gate configured but not enrolled → no mutation.
            blocked = mod.production_service_write(
                cfg,
                "app1",
                unit,
                "start",
                dispatch,
                {"ActiveState": "failed", "InvocationID": "inv-pre"},
                ssh,
            )
            self.assertFalse(blocked)
            self.assertEqual(mutations, [])

            enrolled = mod.enroll(
                enrollment_database=str(enroll_db),
                acceptance_path=str(accept.resolve()),
                expected_release_commit_sha=release,
                expected_artifact_sha256=artifact,
                expected_device_id="app1",
                expected_resource_id=unit,
                expected_operation="start",
                expected_contract_version="v1",
            )
            self.assertEqual(enrolled.get("status"), "enrolled")
            # Registries must stay empty even after local software enrollment.
            from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
            from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS

            self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
            self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})

            ok = mod.production_service_write(
                cfg,
                "app1",
                unit,
                "start",
                dispatch,
                {"ActiveState": "failed", "InvocationID": "inv-pre"},
                ssh,
                verify=lambda: {
                    "ActiveState": "active",
                    "InvocationID": "inv-post",
                    "ok": True,
                    "observed_state": {
                        "ActiveState": "active",
                        "InvocationID": "inv-post",
                    },
                },
            )
        self.assertTrue(ok)
        self.assertEqual(len(mutations), 1)

    @unittest.skipIf(os.name == "nt", "requires POSIX UID and mode-bit trust; mandatory on Linux")
    def test_isolated_docker_write_observed_before_state_typed(self):
        """Docker start requires observed exited before-state; typed confirmed_applied journal."""
        mod = self._generate_module()
        from test_v237_production_artifact_acceptance import _private_db

        db = _private_db(self.base, "agent.sqlite")
        enroll_db = _private_db(self.base, "enroll-docker.sqlite")
        dispatch = "f" * 64
        ident = "a" * 64
        release = "3" * 40
        artifact = "4" * 64
        # Docker enrollment uses resource_id=container id via production_docker_write.
        digest = mod.computed_contract_digest("systemd-enrolled-start", "v1")
        now = time.time()
        accept = self.base / "accept-docker.json"
        accept.write_text(
            json.dumps(
                {
                    "accepted": True,
                    "target": "systemd-enrolled-start",
                    "contract_version": "v1",
                    "release_commit_sha": release,
                    "artifact_sha256": artifact,
                    "device_id": "loki",
                    "resource_id": ident,
                    "operation": "start",
                    "operator": "ops@example.com",
                    "accepted_at": now - 5,
                    "expires_at": now + 3600,
                    "test_evidence": {
                        "verified": True,
                        "suite": "phase20-docker",
                        "observed_at": now - 1,
                        "operator": "ops@example.com",
                    },
                    "contract_sha256": digest,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(accept, 0o600)
        enrolled = mod.enroll(
            enrollment_database=str(enroll_db),
            acceptance_path=str(accept.resolve()),
            expected_release_commit_sha=release,
            expected_artifact_sha256=artifact,
            expected_device_id="loki",
            expected_resource_id=ident,
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(enrolled.get("status"), "enrolled", enrolled)
        self._seed_reservation(db, dispatch=dispatch, target="docker:loki", fence_token=13)
        mod.ensure_execution_schema(db)

        state = {
            "Id": ident,
            "State": "exited",
            "StartedAt": "t0",
            "RestartPolicy": "no",
            "Health": "none",
            "Name": "loki",
        }

        def observe(_cid):
            return dict(state)

        cfg = self._authority_cfg(
            device="loki",
            unit="loki.service",
            enrollment_database=str(enroll_db),
            enrollment_target="systemd-enrolled-start",
            enrollment_version="v1",
            release_commit_sha=release,
            contract_sha256=digest,
            artifact_sha256=artifact,
        )
        env = {
            "INFRAOPS_AGENT_STOP_DATABASE": str(db),
            "INFRAOPS_AGENT_DATABASE_UID": str(os.geteuid()),
            "INFRAOPS_EXECUTOR_ID": "phase20-docker:1",
            "INFRAOPS_EXECUTOR_STOP_FILE": str(self.base / "absent-stop"),
            "INFRAOPS_DEPLOYMENT": "test",
        }
        helper = types.SimpleNamespace(returncode=0, stdout="applied\n", stderr="")

        def fake_run(argv, **kwargs):
            self.assertIn("docker", argv)
            self.assertIn(ident, argv)
            state["State"] = "running"
            state["StartedAt"] = "t1"
            return helper

        with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(
            mod, "executor_stop_active", return_value=False
        ), mock.patch.object(
            mod, "production_dispatch_token", return_value=13
        ), mock.patch.object(
            mod,
            "_load_authorize_transport_write",
            return_value=lambda **kwargs: {"allowed": True, "reason": "ok"},
        ), mock.patch.object(mod.subprocess, "run", side_effect=fake_run):
            ok = mod.production_docker_write(
                "loki",
                ident,
                dispatch,
                config=cfg,
                observe=observe,
            )
        self.assertTrue(ok)
        with closing(sqlite3.connect(db)) as conn, conn:
            journal = conn.execute(
                "SELECT detail FROM recovery_execution_journal WHERE dispatch=? ORDER BY seq DESC LIMIT 1",
                (dispatch,),
            ).fetchone()
        self.assertIsNotNone(journal)
        detail = json.loads(journal[0])
        self.assertEqual(detail.get("mutation", {}).get("outcome"), "confirmed_applied")
        self.assertEqual(detail.get("mutation", {}).get("observed", {}).get("State"), "running")


if __name__ == "__main__":
    unittest.main()
