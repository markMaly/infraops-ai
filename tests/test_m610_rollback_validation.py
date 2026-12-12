"""Fault injection against the real deployer with temporary files and mocked services."""
import json
from pathlib import Path
import sqlite3
import unittest
from unittest import mock
import test_deploy as fixture


class RollbackValidationTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.DeploymentTests("test_health_failure_preserves_candidate_and_prior_ledger")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.api=fixture.DEPLOY
        self.config=self.f.config
        self.plan=self.f.plan()
        self.sources={"agent_path":fixture.agent("2.35"),"executor_path":b"updated=True\n"}

    def test_candidate_start_failure_preserves_new_database_and_external_ledger(self):
        db_path=Path(self.config["database_paths"][0])
        ledger=Path(self.config["executor_ledger_paths"][0])
        calls=[]
        def lifecycle(config,key):
            calls.append(key)
            if key=="start_commands":
                with sqlite3.connect(db_path) as db:
                    db.execute("INSERT INTO evidence VALUES (2)")
                with ledger.open("a") as out:
                    out.write('{"status":"uncertain"}\n')
                raise RuntimeError("candidate failed after writes")
        with mock.patch.object(self.api,"lifecycle",side_effect=lifecycle), mock.patch.object(self.api,"check_health") as health:
            with self.assertRaisesRegex(RuntimeError,"database compatibility"):
                self.api.install(self.config,self.plan,self.sources)
            health.assert_not_called()
        self.assertEqual(calls,["stop_commands","start_commands","stop_commands"])
        self.assertEqual(self.api.installed_sources(self.config),self.sources)
        with sqlite3.connect(db_path) as db:
            self.assertEqual(db.execute("SELECT id FROM evidence ORDER BY id").fetchall(),[(1,),(2,)])
        self.assertIn("uncertain",ledger.read_text())
        marker=json.loads(self.api.pending_path(self.config).read_text())
        self.assertTrue(marker["candidate_start_attempted"])
        self.assertTrue(marker["database_backups"])
        self.assertTrue(marker["executor_ledger_backups"])
        with mock.patch.object(self.api,"lifecycle") as retry:
            with self.assertRaises(RuntimeError):
                self.api.install(self.config,self.plan,self.sources)
            retry.assert_not_called()

    def test_process_death_before_candidate_start_preserves_pending(self):
        original=self.api.installed_sources(self.config)
        def lifecycle(config,key):
            if key=="stop_commands":
                raise SystemExit(99)
        with mock.patch.object(self.api,"lifecycle",side_effect=lifecycle), mock.patch.object(self.api,"check_health") as health:
            with self.assertRaises(SystemExit):
                self.api.install(self.config,self.plan,self.sources)
            health.assert_not_called()
        self.assertEqual(self.api.installed_sources(self.config),original)
        self.assertTrue(self.api.pending_path(self.config).exists())
        # Pre-mutate death: originals intact → safe auto-recovery on next plan.
        recovered=self.api.make_plan(self.f.repo,self.config,self.plan["commit"])
        self.assertFalse(self.api.pending_path(self.config).exists())
        self.assertEqual(recovered["commit"],self.plan["commit"])

    def test_state_publication_failure_after_start_never_restarts_old_code(self):
        write=self.api.atomic_write
        def fail_state(path,data,metadata=None):
            if path==Path(self.config["state_path"]):
                raise OSError("state publication failure")
            return write(path,data,metadata)
        with mock.patch.object(self.api,"atomic_write",side_effect=fail_state), mock.patch.object(self.api,"lifecycle") as lifecycle, mock.patch.object(self.api,"check_health"):
            with self.assertRaisesRegex(RuntimeError,"rollback incomplete"):
                self.api.install(self.config,self.plan,self.sources)
        self.assertEqual(self.api.installed_sources(self.config),self.sources)
        self.assertTrue(self.api.pending_path(self.config).exists())
        self.assertEqual([call.args[1] for call in lifecycle.call_args_list],["stop_commands","start_commands","stop_commands"])
