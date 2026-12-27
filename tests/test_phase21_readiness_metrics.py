"""Phase XXI: readiness snapshot + Prometheus metrics; no false auto-recovery claim."""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from resolver.readiness_observability import build_ready_snapshot, render_prometheus_metrics


class Phase21ReadinessMetricsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-p21-ready-")
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "agent.sqlite"
        self.db.touch()
        os.chmod(self.db, 0o600)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.executescript(
                """
                CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL);
                CREATE TABLE recovery_execution_claims(
                    dispatch TEXT PRIMARY KEY, state TEXT, executor_id TEXT, observed REAL);
                CREATE TABLE resolver_heartbeat(
                    worker TEXT PRIMARY KEY, status TEXT, updated REAL, errors INTEGER);
                CREATE TABLE jira_outbox(
                    id INTEGER PRIMARY KEY, incident TEXT, generation INTEGER,
                    action TEXT, payload TEXT, status TEXT, observed REAL);
                """
            )
            db.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"auto_mode": "full", "emergency_stop": False}),),
            )
            db.execute(
                "INSERT INTO resolver_heartbeat VALUES ('resolver','ok',1.0,0)"
            )

    def test_ops_blocked_never_claims_auto_recovery(self):
        snap = build_ready_snapshot(
            database=self.db,
            stop_active=True,
            trusted_database=True,
        )
        self.assertTrue(snap["ops_blocked"])
        self.assertFalse(snap["auto_recovery_available"])
        self.assertFalse(snap["production_writes_authorized"])

        text = render_prometheus_metrics(snap)
        self.assertIn("infraops_auto_recovery_available 0", text)
        self.assertIn("infraops_ops_blocked 1", text)
        self.assertIn("infraops_emergency_stop 1", text)

    def test_model_registry_metrics_are_exported(self):
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("CREATE TABLE ai_model_registry(model TEXT PRIMARY KEY, artifact_sha256 TEXT NOT NULL, registered REAL NOT NULL, state TEXT NOT NULL)")
            db.execute("CREATE TABLE ai_model_switches(id INTEGER PRIMARY KEY, previous TEXT NOT NULL, selected TEXT NOT NULL, action TEXT NOT NULL, observed REAL NOT NULL)")
            db.execute("CREATE TABLE ai_model_acceptance(model TEXT PRIMARY KEY, artifact_sha256 TEXT NOT NULL, benchmark_digest TEXT NOT NULL, accepted REAL NOT NULL)")
            db.execute("CREATE TABLE ai_provider_registry(provider TEXT PRIMARY KEY, kind TEXT NOT NULL, backend TEXT NOT NULL, endpoint TEXT NOT NULL, state TEXT NOT NULL, capabilities_json TEXT NOT NULL, observed REAL NOT NULL, metadata_json TEXT NOT NULL)")
            db.execute("CREATE TABLE ai_model_capabilities(model TEXT NOT NULL, capability TEXT NOT NULL, priority INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(model, capability))")
            db.execute("CREATE TABLE ai_model_lifecycle(id INTEGER PRIMARY KEY, model TEXT NOT NULL, previous TEXT NOT NULL, state TEXT NOT NULL, reason TEXT NOT NULL, observed REAL NOT NULL)")
            db.execute("INSERT INTO ai_model_registry VALUES ('replacement',?,?,?)", ("a" * 64, 1.0, "validated"))
            db.execute("INSERT INTO ai_provider_registry VALUES ('local','ollama','local','https://ai.example','active','[]',1.0,'{}')")
        snap=build_ready_snapshot(database=self.db,stop_active=False,trusted_database=True)
        text=render_prometheus_metrics(snap)
        self.assertIn('infraops_ai_model_registry_models{state="validated"} 1',text)
        samples = [line for line in text.splitlines() if line.startswith('infraops_ai_model_registry_provider_up{')]
        self.assertEqual(len(samples), 1)
        labels, value = samples[0].split('} ', 1)
        self.assertEqual(set(labels.split('{', 1)[1].split(',')), {'backend="local"', 'provider="local"'})
        self.assertEqual(value, '1')

    def test_cloud_only_not_ready_without_deployment_bound_acceptance(self):
        from unittest.mock import patch

        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute('UPDATE resolver_settings SET data=? WHERE id=1', (json.dumps({'ai_mode':'cloud_only'}),))
        real_is_file = Path.is_file
        real_stat = Path.stat
        def is_file(path):
            return True if str(path).replace('\\', '/') == '/run/secrets/openai' else real_is_file(path)
        def stat(path, *args, **kwargs):
            if str(path).replace('\\', '/') == '/run/secrets/openai':
                from types import SimpleNamespace
                return SimpleNamespace(st_size=1)
            return real_stat(path, *args, **kwargs)
        with patch.object(Path, 'is_file', is_file), patch.object(Path, 'stat', stat):
            snap = build_ready_snapshot(database=self.db, stop_active=False, trusted_database=True)
        self.assertTrue(snap['effective_runtime']['openai_secret_present'])
        self.assertFalse(snap['effective_runtime']['cloud_only_ai_ready'])
        self.assertEqual(snap['effective_runtime']['ai_inference_blocker'], 'deployment_bound_model_acceptance_unavailable')
        self.assertFalse(snap['safety']['CLOUD_ONLY_AI_READY'])

    def test_verifying_and_jira_backlog_surface(self):
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute(
                "INSERT INTO recovery_execution_claims VALUES ('a'*64,'verifying','exec',1.0)".replace(
                    "'a'*64", "'" + ("a" * 64) + "'"
                )
            )
            db.execute(
                "INSERT INTO jira_outbox(incident,generation,action,payload,status,observed) VALUES (?,?,?,?,?,?)",
                ("INC-1", 1, "resolve", "{}", "pending", 1.0),
            )
        snap = build_ready_snapshot(
            database=self.db,
            stop_active=False,
            trusted_database=True,
        )
        self.assertEqual(snap["verifying_pending_claims"], 1)
        self.assertEqual(snap["jira_backlog"], 1)
        self.assertTrue(snap["ops_blocked"])
        self.assertFalse(snap["auto_recovery_available"])
        text = render_prometheus_metrics(snap)
        self.assertIn("infraops_verifying_pending_claims 1", text)
        self.assertIn("infraops_jira_backlog 1", text)
        self.assertIn('infraops_worker_healthy{worker="resolver"} 1', text)


if __name__ == "__main__":
    unittest.main()
