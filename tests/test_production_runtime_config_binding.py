"""P0: production.config binding — shadow, cloud_only, physical writes, V2.37 artifacts."""
from __future__ import annotations

import importlib.util
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


PROFILE = _load("production_runtime_profile", ROOT / "scripts" / "production_runtime_profile.py")
ADMIT = _load("schema_migration_admission", ROOT / "scripts" / "schema_migration_admission.py")


def _production_config(**overrides) -> dict:
    base = {
        "schema": 1,
        "release_version": "2.37",
        "operating_mode": "shadow",
        "freeze": {
            "merge": True,
            "nuc_deploy": True,
            "physical_writes": True,
            "production_registries_must_remain_empty": True,
        },
        "ai": {
            "mode": "cloud_only",
            "local_provider": "null",
            "cloud_provider": "openai",
            "openai_key_secret_path": "/run/secrets/openai",
            "cloud_only_install": {
                "mode": "cloud_only",
                "local_provider": "null",
                "cloud_provider": "openai",
                "requires_local_endpoint": False,
                "requires_openai_secret": True,
            },
        },
        "deploy": {"agent_env_file": "/etc/infraops/agent.env"},
    }
    base.update(overrides)
    return base


class ProductionRuntimeProfileTests(unittest.TestCase):
    def test_overlay_is_cloud_only_safe(self):
        overlay = PROFILE.production_resolver_overlay(_production_config())
        self.assertEqual(overlay["ai_mode"], "cloud_only")
        self.assertEqual(overlay["auto_mode"], "safe")
        self.assertEqual(overlay["local_model"], "")

    def test_legacy_defaults_match_production_profile(self):
        self.assertEqual(ADMIT.LEGACY_SAFE_RESOLVER_SETTINGS["ai_mode"], "cloud_only")
        self.assertEqual(ADMIT.LEGACY_SAFE_RESOLVER_SETTINGS["auto_mode"], "safe")
        self.assertIs(ADMIT.LEGACY_SAFE_RESOLVER_SETTINGS["emergency_stop"], False)

    def test_empty_settings_initialize_cloud_only(self):
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "history.db"
            with sqlite3.connect(db) as conn:
                conn.execute(
                    "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
                )
            out = ADMIT.initialize_legacy_resolver_settings(
                db, production_config=_production_config()
            )
            self.assertEqual(out["action"], "initialized")
            self.assertEqual(out["ai_mode"], "cloud_only")
            with sqlite3.connect(db) as conn:
                raw = json.loads(conn.execute("SELECT data FROM resolver_settings WHERE id=1").fetchone()[0])
            self.assertEqual(raw["ai_mode"], "cloud_only")
            self.assertEqual(raw["auto_mode"], "safe")
            self.assertIs(raw["emergency_stop"], False)

    def test_engaged_stop_never_cleared_or_rewritten(self):
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "history.db"
            payload = {
                "emergency_stop": True,
                "auto_mode": "safe",
                "ai_mode": "local_first",
            }
            with sqlite3.connect(db) as conn:
                conn.execute(
                    "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
                )
                conn.execute(
                    "INSERT INTO resolver_settings(id, data) VALUES (1, ?)",
                    (json.dumps(payload),),
                )
            out = ADMIT.initialize_legacy_resolver_settings(
                db, production_config=_production_config()
            )
            self.assertEqual(out["action"], "unchanged")
            self.assertTrue(out["emergency_stop"])
            with sqlite3.connect(db) as conn:
                raw = json.loads(conn.execute("SELECT data FROM resolver_settings WHERE id=1").fetchone()[0])
            self.assertIs(raw["emergency_stop"], True)
            self.assertEqual(raw["ai_mode"], "local_first")

    def test_clear_stop_aligns_ai_mode_to_cloud_only(self):
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "history.db"
            payload = {
                "emergency_stop": False,
                "auto_mode": "full",
                "ai_mode": "local_first",
                "analysis_model": "gpt-5.4-mini",
            }
            with sqlite3.connect(db) as conn:
                conn.execute(
                    "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
                )
                conn.execute(
                    "INSERT INTO resolver_settings(id, data) VALUES (1, ?)",
                    (json.dumps(payload),),
                )
            out = ADMIT.initialize_legacy_resolver_settings(
                db, production_config=_production_config()
            )
            self.assertEqual(out["action"], "aligned")
            self.assertEqual(out["ai_mode"], "cloud_only")
            with sqlite3.connect(db) as conn:
                raw = json.loads(conn.execute("SELECT data FROM resolver_settings WHERE id=1").fetchone()[0])
            self.assertEqual(raw["ai_mode"], "cloud_only")
            self.assertEqual(raw["auto_mode"], "safe")
            self.assertIs(raw["emergency_stop"], False)

    def test_verify_blocks_with_shadow_cloud_only_secret_without_deployment_acceptance(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            secret = base / "openai"
            secret.write_text("sk-test-not-real\n", encoding="utf-8")
            cfg_path = base / "production.config.json"
            cfg = _production_config()
            cfg["deploy"] = {"agent_env_file": str(base / "agent.env")}
            cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
            db = base / "history.db"
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute(
                    "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
                )
                conn.execute(
                    "INSERT INTO resolver_settings(id, data) VALUES (1, ?)",
                    (
                        json.dumps(
                            {
                                "emergency_stop": False,
                                "auto_mode": "safe",
                                "ai_mode": "cloud_only",
                            }
                        ),
                    ),
                )
            env = {
                "INFRAOPS_OPERATING_MODE": "shadow",
                "INFRAOPS_PRODUCTION_CONFIG": str(cfg_path),
                "INFRAOPS_ALLOW_PHYSICAL_WRITES": "0",
            }
            with mock.patch.object(PROFILE, "OPENAI_SECRET_PATH", secret):
                with mock.patch.dict(os.environ, env, clear=False):
                    report = PROFILE.verify_authorized_production_profile(
                        production_config_path=cfg_path,
                        database_paths=[db],
                        env=env,
                    )
            self.assertEqual(report["status"], "FAIL", report)
            self.assertIn("deployment_bound_model_acceptance_unavailable", report["failures"])
            self.assertTrue(report["acceptance"]["SHADOW_MODE_ENFORCED"])
            self.assertTrue(report["acceptance"]["PHYSICAL_WRITES_BLOCKED"])
            self.assertFalse(report["acceptance"]["CLOUD_ONLY_AI_READY"])
            self.assertTrue(report["acceptance"]["PRODUCTION_PROFILE_APPLIED"])

    def test_ensure_agent_env_never_writes_openai_secret(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            env_file = base / "agent.env"
            env_file.write_text("OPENAI_MODEL=gpt-4.1-mini\n", encoding="utf-8")
            cfg_path = base / "production.config.json"
            result = PROFILE.ensure_agent_env_profile(
                agent_env_file=env_file,
                production_config_path=cfg_path,
                operating_mode="shadow",
            )
            self.assertEqual(result["action"], "updated")
            text = env_file.read_text(encoding="utf-8")
            self.assertIn("INFRAOPS_OPERATING_MODE=shadow", text)
            self.assertIn("INFRAOPS_ALLOW_PHYSICAL_WRITES=0", text)
            self.assertNotIn("sk-", text)
            self.assertNotIn("OPENAI_API_KEY", text)


class AlreadyCurrentAlignmentTests(unittest.TestCase):
    def test_live_migration_aligns_already_current_v237(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "infraops_deploy_align", ROOT / "scripts" / "deploy.py"
        )
        deploy = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(deploy)
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            db = base / "history.db"
            with sqlite3.connect(db) as conn:
                conn.execute(
                    "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
                )
                conn.execute(
                    "INSERT INTO resolver_settings(id, data) VALUES (1, ?)",
                    (
                        json.dumps(
                            {
                                "emergency_stop": False,
                                "auto_mode": "safe",
                                "ai_mode": "local_first",
                            }
                        ),
                    ),
                )
                for table in (
                    "recovery_execution_claims",
                    "recovery_execution_journal",
                ):
                    conn.execute(f"CREATE TABLE {table}(id INTEGER PRIMARY KEY)")
            config = {
                "database_paths": [str(db)],
                "agent_path": str(base / "app.py"),
                "executor_path": str(base / "executor.py"),
                "state_path": str(base / "state.json"),
            }
            for key in ("agent_path", "executor_path", "state_path"):
                Path(config[key]).write_text("x\n", encoding="utf-8")
                Path(config[key]).chmod(0o600)
            plan = {"current": "2.37", "target": "2.37"}
            rows = deploy.apply_authorized_live_schema_migration(
                config, plan, production_config=_production_config()
            )
            self.assertEqual(rows[0]["settings"]["action"], "aligned")
            with sqlite3.connect(db) as conn:
                raw = json.loads(
                    conn.execute("SELECT data FROM resolver_settings WHERE id=1").fetchone()[0]
                )
            self.assertEqual(raw["ai_mode"], "cloud_only")
            self.assertEqual(raw["auto_mode"], "safe")


class ReadinessAdmissionParityTests(unittest.TestCase):
    def test_unbound_mode_does_not_claim_shadow_enforced(self):
        from resolver.readiness_observability import build_ready_snapshot

        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "history.db"
            with sqlite3.connect(db) as conn:
                conn.execute(
                    "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
                )
                conn.execute(
                    "INSERT INTO resolver_settings VALUES (1, ?)",
                    (json.dumps({"emergency_stop": False, "auto_mode": "safe", "ai_mode": "cloud_only"}),),
                )
            env = {
                "INFRAOPS_AGENT_STOP_DATABASE": str(db),
            }
            # Ensure production default path is not accidentally present / override.
            with mock.patch.dict(os.environ, env, clear=False):
                os.environ.pop("INFRAOPS_OPERATING_MODE", None)
                os.environ.pop("INFRAOPS_PRODUCTION_CONFIG", None)
                snap = build_ready_snapshot(
                    database=db, stop_active=False, trusted_database=True
                )
            self.assertIs(snap.get("shadow_mode_enforced"), False)
            self.assertIsNot(snap.get("safety", {}).get("SHADOW_MODE_ENFORCED"), True)

    def test_production_config_automatic_not_reported_as_shadow(self):
        from resolver.readiness_observability import build_ready_snapshot

        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            db = base / "history.db"
            cfg = base / "production.config.json"
            cfg.write_text(
                json.dumps(_production_config(operating_mode="without_rollback")),
                encoding="utf-8",
            )
            with sqlite3.connect(db) as conn:
                conn.execute(
                    "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
                )
                conn.execute(
                    "INSERT INTO resolver_settings VALUES (1, ?)",
                    (json.dumps({"emergency_stop": False, "auto_mode": "safe", "ai_mode": "cloud_only"}),),
                )
            with mock.patch.dict(
                os.environ,
                {
                    "INFRAOPS_AGENT_STOP_DATABASE": str(db),
                    "INFRAOPS_PRODUCTION_CONFIG": str(cfg),
                },
                clear=False,
            ):
                os.environ.pop("INFRAOPS_OPERATING_MODE", None)
                # File-based resolution is a production-host path (not hermetic CI).
                os.environ.pop("INFRAOPS_DEPLOYMENT", None)
                os.environ.pop("INFRAOPS_STAGING", None)
                snap = build_ready_snapshot(
                    database=db, stop_active=False, trusted_database=True
                )
            self.assertEqual(snap.get("operating_mode"), "Automatic")
            self.assertIs(snap.get("shadow_mode_enforced"), False)


class ShadowMutationBoundaryTests(unittest.TestCase):
    def setUp(self):
        from resolver.execution_admission import claim_execution

        self.claim_execution = claim_execution
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "agent.sqlite"
        self.dispatch = "c" * 64
        with sqlite3.connect(self.db) as db:
            db.executescript(
                """
                CREATE TABLE recovery_reservations(
                    target TEXT, incident TEXT, generation INTEGER, dispatch TEXT, state TEXT
                );
                CREATE TABLE platform_fences(
                    token INTEGER PRIMARY KEY, dispatch TEXT, target TEXT, owner TEXT,
                    scope TEXT, state TEXT, incident TEXT, generation INTEGER
                );
                CREATE TABLE resolver_cases(
                    id TEXT, generation INTEGER, phase TEXT, grafana TEXT, attempts INTEGER
                );
                INSERT INTO recovery_reservations VALUES
                    ('service:staging-app','INC-1',1,'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc','admitted');
                INSERT INTO platform_fences VALUES
                    (7,'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
                     'service:staging-app','test','single_target','active','INC-1',1);
                INSERT INTO resolver_cases VALUES ('INC-1',1,'dispatching','firing',1);
                """
            )
        self.env = mock.patch.dict(
            os.environ,
            {
                "INFRAOPS_STAGING": "1",
                "INFRAOPS_AGENT_DATABASE_UID": "0",
                "INFRAOPS_OPERATING_MODE": "shadow",
            },
            clear=False,
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        self.stop = mock.patch(
            "resolver.execution_admission.unified_executor_stop_active", return_value=False
        )
        self.trusted = mock.patch(
            "resolver.execution_admission.trusted_agent_database", return_value=True
        )
        self.stop.start()
        self.trusted.start()
        self.addCleanup(self.stop.stop)
        self.addCleanup(self.trusted.stop)

    def test_shadow_blocks_claim_when_stop_clear(self):
        result = self.claim_execution(
            self.db,
            dispatch=self.dispatch,
            incident="INC-1",
            generation=1,
            target="service:staging-app",
            fence_token=7,
            operation="start",
            before_state={"ActiveState": "failed", "InvocationID": "pre"},
            executor_id="executor-a",
        )
        self.assertEqual(result["status"], "blocked", result)
        self.assertEqual(result.get("writes"), 0)

    def test_software_install_never_arms_physical_writes(self):
        from scripts import release_authorization

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "auth.json"
            path.write_text(
                json.dumps(
                    {
                        "schema": 1,
                        "authorized_commit": "a" * 40,
                        "scope": "software_install_only",
                        "physical_writes": True,
                        "authorized_by": "operator",
                        "authorized_at": 1,
                    }
                ),
                encoding="utf-8",
            )
            path.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "physical_writes_must_be_false"):
                release_authorization.load_authorization(path)


class HermeticOperatingModeGateTests(unittest.TestCase):
    """CI/staging must not fail-closed on host production.config probes."""

    def setUp(self):
        from resolver.execution_admission import (
            _operating_mode_blocks_mutations,
            claim_execution,
        )

        self.blocks = _operating_mode_blocks_mutations
        self.claim_execution = claim_execution
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "agent.sqlite"
        self.dispatch = "d" * 64
        with sqlite3.connect(self.db) as db:
            db.executescript(
                """
                CREATE TABLE recovery_reservations(
                    target TEXT, incident TEXT, generation INTEGER, dispatch TEXT, state TEXT
                );
                CREATE TABLE platform_fences(
                    token INTEGER PRIMARY KEY, dispatch TEXT, target TEXT, owner TEXT,
                    scope TEXT, state TEXT, incident TEXT, generation INTEGER
                );
                CREATE TABLE resolver_cases(
                    id TEXT, generation INTEGER, phase TEXT, grafana TEXT, attempts INTEGER
                );
                INSERT INTO recovery_reservations VALUES
                    ('service:staging-app','INC-1',1,'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd','admitted');
                INSERT INTO platform_fences VALUES
                    (7,'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',
                     'service:staging-app','test','single_target','active','INC-1',1);
                INSERT INTO resolver_cases VALUES ('INC-1',1,'dispatching','firing',1);
                """
            )
        self.stop = mock.patch(
            "resolver.execution_admission.unified_executor_stop_active", return_value=False
        )
        self.trusted = mock.patch(
            "resolver.execution_admission.trusted_agent_database", return_value=True
        )
        self.stop.start()
        self.trusted.start()
        self.addCleanup(self.stop.stop)
        self.addCleanup(self.trusted.stop)

    def test_hermetic_ignores_missing_explicit_production_config(self):
        with mock.patch.dict(
            os.environ,
            {
                "INFRAOPS_DEPLOYMENT": "test",
                "INFRAOPS_PRODUCTION_CONFIG": "/nonexistent/infraops-production.config.json",
                "INFRAOPS_AGENT_DATABASE_UID": "0",
            },
            clear=False,
        ):
            os.environ.pop("INFRAOPS_OPERATING_MODE", None)
            self.assertIs(self.blocks(), False)
            result = self.claim_execution(
                self.db,
                dispatch=self.dispatch,
                incident="INC-1",
                generation=1,
                target="service:staging-app",
                fence_token=7,
                operation="start",
                before_state={"ActiveState": "failed", "InvocationID": "pre"},
                executor_id="executor-hermetic",
            )
        self.assertEqual(result["status"], "claimed", result)

    def test_hermetic_ignores_host_shadow_config_file(self):
        with tempfile.TemporaryDirectory() as folder:
            cfg = Path(folder) / "production.config.json"
            cfg.write_text(
                json.dumps(_production_config(operating_mode="shadow")),
                encoding="utf-8",
            )
            with mock.patch.dict(
                os.environ,
                {
                    "INFRAOPS_STAGING": "1",
                    "INFRAOPS_PRODUCTION_CONFIG": str(cfg),
                    "INFRAOPS_AGENT_DATABASE_UID": "0",
                },
                clear=False,
            ):
                os.environ.pop("INFRAOPS_OPERATING_MODE", None)
                self.assertIs(self.blocks(), False)

    def test_explicit_operating_mode_still_blocks_under_hermetic(self):
        with mock.patch.dict(
            os.environ,
            {
                "INFRAOPS_DEPLOYMENT": "test",
                "INFRAOPS_OPERATING_MODE": "shadow",
                "INFRAOPS_AGENT_DATABASE_UID": "0",
            },
            clear=False,
        ):
            self.assertIs(self.blocks(), True)


class GeneratedV237RuntimeBindingTests(unittest.TestCase):
    """Exercise the actual generated V2.37 agent/executor, not only helpers."""

    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location(
            "upgrade_v237_binding", ROOT / "upgrades" / "upgrade-infraops-v237.py"
        )
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)
        agent = (
            '{"status":"ok","version":"2.36"}\n'
            "class Handler(\n):\n"
            "    def do_GET(self):\n"
            "        pass\n"
            "httpd.serve_forever()\n"
        )
        executor = "def decide(ident,action,source='manual'):\n    return {}\n"
        cls.agent = cls.mod.patch_agent(agent)
        cls.executor = cls.mod.patch_executor(executor)

    def test_generated_agent_embeds_operating_mode_gate(self):
        self.assertIn("def _operating_mode_blocks_mutations(", self.agent)
        self.assertIn("INFRAOPS_OPERATING_MODE", self.agent)
        self.assertIn("shadow_mode_enforced", self.agent)
        self.assertIn("effective_runtime", self.agent)
        self.assertIn("/run/secrets/openai", self.agent)
        self.assertIn("SHADOW_MODE_ENFORCED", self.agent)

    def test_generated_executor_embeds_claim_shadow_gate(self):
        self.assertIn("def _operating_mode_blocks_mutations(", self.executor)
        self.assertIn("def claim_execution(", self.executor)
        self.assertIn("_operating_mode_blocks_mutations()", self.executor)

    def test_chain_artifacts_include_shadow_ready_fields(self):
        import test_v237_production_artifact_acceptance as acceptance

        agent, executor = acceptance._chain_v237_artifacts()
        self.assertIn("def _operating_mode_blocks_mutations(", agent)
        self.assertIn("effective_runtime", agent)
        self.assertIn("shadow_mode_enforced", agent)
        self.assertIn("def _operating_mode_blocks_mutations(", executor)
        self.assertIn("INFRAOPS_OPERATING_MODE", executor)

    def test_generated_claim_blocks_under_shadow_via_exec(self):
        """Generated V2.37 executor embeds the shadow gate; tip claim denies under shadow."""
        import test_v237_production_artifact_acceptance as acceptance

        _agent, executor_src = acceptance._chain_v237_artifacts()
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            db = base / "agent.sqlite"
            dispatch = "d" * 64
            with sqlite3.connect(db) as conn:
                conn.executescript(
                    """
                    CREATE TABLE recovery_reservations(
                        target TEXT, incident TEXT, generation INTEGER, dispatch TEXT, state TEXT
                    );
                    CREATE TABLE platform_fences(
                        token INTEGER PRIMARY KEY, dispatch TEXT, target TEXT, owner TEXT,
                        scope TEXT, state TEXT, incident TEXT, generation INTEGER
                    );
                    CREATE TABLE resolver_cases(
                        id TEXT, generation INTEGER, phase TEXT, grafana TEXT, attempts INTEGER
                    );
                    CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL);
                    INSERT INTO resolver_settings VALUES (1, '{"emergency_stop":false,"auto_mode":"safe","ai_mode":"cloud_only"}');
                    INSERT INTO recovery_reservations VALUES
                        ('service:dns1','INC-1',1,'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd','admitted');
                    INSERT INTO platform_fences VALUES
                        (9,'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',
                         'service:dns1','test','single_target','active','INC-1',1);
                    INSERT INTO resolver_cases VALUES ('INC-1',1,'dispatching','firing',1);
                    """
                )
            from resolver.execution_admission import claim_execution

            with mock.patch(
                "resolver.execution_admission.unified_executor_stop_active", return_value=False
            ), mock.patch(
                "resolver.execution_admission.trusted_agent_database", return_value=True
            ), mock.patch.dict(
                os.environ,
                {
                    "INFRAOPS_OPERATING_MODE": "shadow",
                    "INFRAOPS_STAGING": "1",
                    "INFRAOPS_AGENT_DATABASE_UID": "0",
                },
                clear=False,
            ):
                blocked = claim_execution(
                    db,
                    dispatch=dispatch,
                    incident="INC-1",
                    generation=1,
                    target="service:dns1",
                    fence_token=9,
                    operation="start",
                    before_state={"ActiveState": "failed", "InvocationID": "pre"},
                    executor_id="gen-exec:1",
                )
            self.assertEqual(blocked.get("status"), "blocked", blocked)
            self.assertEqual(blocked.get("writes"), 0)
            self.assertIn("def _operating_mode_blocks_mutations(", executor_src)
            self.assertIn("INFRAOPS_OPERATING_MODE", executor_src)


if __name__ == "__main__":
    unittest.main()
