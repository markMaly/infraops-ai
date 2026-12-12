import unittest
import sqlite3
from unittest.mock import patch, Mock
import test_upgrade_v232 as legacy

class DatabaseRecoveryChaosTests(unittest.TestCase):
    def setUp(self):
        self.f=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.env=self.f.env
    def test_restored_database_blocks_settings_and_jira_writes(self):
        self.f.event()
        with sqlite3.connect(self.f.db) as db:
            db.execute("CREATE TABLE offline_recovery_manifest(source_sha256 TEXT,prepared_at REAL,requires_operator_review INTEGER)")
            db.execute("INSERT INTO offline_recovery_manifest VALUES ('digest',100,1)")
        settings=self.env["resolver_settings"]()
        self.assertTrue(settings["emergency_stop"])
        self.assertEqual(settings["auto_mode"],"safe")
        with self.assertRaises(ValueError):
            self.env["resolver_config"](dict(settings,emergency_stop=False,auto_mode="full"))
        client=Mock()
        self.env["resolver_jira_client"]=client
        with patch.dict("os.environ",{"INFRAOPS_JIRA_ENABLED":"1","INFRAOPS_JIRA_WRITE_ENABLED":"1","INFRAOPS_JIRA_OPEN_ON_FIRING":"1"}):
            for name in ("open","publish","reopen_pending","close_pending","problems","forward_publish","multi_publish"):
                self.env["resolver_jira_"+name]()
        client.assert_not_called()
    def test_failed_manifest_read_never_grants_write(self):
        with sqlite3.connect(self.f.db) as db:
            db.execute("CREATE TABLE offline_recovery_manifest(invalid TEXT)")
        with self.assertRaises(sqlite3.Error):
            self.env["resolver_settings"]()
