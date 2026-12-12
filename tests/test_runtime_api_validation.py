import os
import unittest
from unittest.mock import patch,Mock
import test_upgrade_v232 as legacy

class RuntimeConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.f=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.env=self.f.env
        self.defaults=dict(self.env["RESOLVER_DEFAULTS"])
    def test_legacy_config_preserves_emergency_stop(self):
        config=self.env["resolver_config"]
        config(dict(self.defaults,emergency_stop=True,ai_mode="local_only",auto_mode="full",local_model="local:v1"))
        old={k:v for k,v in self.defaults.items() if k not in ("emergency_stop","ai_mode","auto_mode","local_model")}
        result=config(old)["settings"]
        self.assertIs(result["emergency_stop"],True)
        self.assertEqual(result["ai_mode"],"local_only")
        self.assertEqual(result["local_model"],"local:v1")
        self.assertEqual(result["auto_mode"],"full")
    def test_legacy_config_does_not_clear_concurrent_stop(self):
        config=self.env["resolver_config"]
        config(dict(self.defaults,emergency_stop=False))
        original=self.env["resolver_settings"]
        import sqlite3,json
        def stale_read():
            old=original()
            with sqlite3.connect(self.env["DB"]) as db:
                db.execute("UPDATE resolver_settings SET data=? WHERE id=1",(json.dumps(dict(old,emergency_stop=True)),))
            return old
        old={k:v for k,v in self.defaults.items() if k not in ("emergency_stop","ai_mode","auto_mode","local_model","recovery_failure_domains")}
        with patch.dict(self.env,{"resolver_settings":stale_read}):
            config(old)
        self.assertIs(original()["emergency_stop"],True)

    def test_invalid_configuration_does_not_modify_saved_settings(self):
        config=self.env["resolver_config"]
        config(dict(self.defaults,emergency_stop=True))
        before=self.env["resolver_settings"]()
        for change in ({"auto_mode":"unknown"},{"emergency_stop":1},{"ai_mode":"unknown"},{"local_model":"/bad model"},{"local_model":None},{"max_attempts":11},{"verify_seconds":29},{"deadline_seconds":604801},{"verification_model":"unknown"}):
            with self.subTest(change=change),self.assertRaises(ValueError):
                config(dict(self.defaults,**change))
            self.assertEqual(self.env["resolver_settings"](),before)
        with self.assertRaises(ValueError):
            config({"emergency_stop":False})
    def test_local_backend_status_and_probe(self):
        status=self.env["resolver_local_backend_status"]
        with patch.dict(os.environ,{"INFRAOPS_LOCAL_AI_URL":"","INFRAOPS_LOCAL_AI_MODEL":""}):
            self.assertEqual(status()["status"],"not_configured")
        with patch.dict(os.environ,{"INFRAOPS_LOCAL_AI_URL":"http://localhost:11434/v1","INFRAOPS_LOCAL_AI_MODEL":"local:v1"}),patch("time.monotonic",return_value=100):
            self.assertEqual(status()["status"],"configured_unverified")
            self.env["RESOLVER_BACKEND_FAILURES"][("local","local:v1","http://localhost:11434/v1")]=120
            self.assertEqual(status()["cooldown_seconds"],20)
            self.assertEqual(status()["status"],"circuit_open")
            self.env["local_ai_probe"]=Mock(return_value={"status":"healthy"})
            self.assertEqual(self.env["resolver_test_local_backend"](),{"status":"healthy"})
            self.env["local_ai_probe"].assert_called_once_with("http://localhost:11434/v1","local:v1")
