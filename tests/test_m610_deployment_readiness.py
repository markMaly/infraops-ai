from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from scripts import m610_deployment_readiness as readiness


class DeploymentReadinessTests(unittest.TestCase):
    sha="a"*40

    def host(self):
        return {"architecture":"x86_64","cpu_count":4,
                "memory_total_bytes":16*1024*readiness.MIB,
                "memory_available_bytes":8*1024*readiness.MIB}

    def api(self,root):
        api=Mock()
        api.load_config.return_value={"backup_root":str(root)}
        api.make_plan.return_value={"commit":self.sha}
        api.database_preflight.return_value=[{"estimated_bytes":4096}]
        api.validate_executor_ledgers.return_value=[{"estimated_bytes":2048}]
        return api

    def test_healthy_diagnostics_never_authorize(self):
        with tempfile.TemporaryDirectory() as folder:
            api=self.api(folder)
            with patch.object(readiness.shutil,"disk_usage",return_value=Mock(free=10*1024*readiness.MIB)):
                result=readiness.readiness(".",Path("config.json"),self.sha,api,self.host)
            self.assertEqual(result["diagnostic_status"],"PASS")
            self.assertFalse(result["release_authorized"])
            self.assertEqual(result["decision"],"NO_GO")
            self.assertEqual(result["checks"]["actual_quiescence"]["status"],"NOT_VERIFIED")
            api.observe_quiescence.assert_called_once_with(api.load_config.return_value,stopped=False)
            api.install.assert_not_called()
            api.lifecycle.assert_not_called()

    def test_invalid_configuration_skips_dependent_checks(self):
        api=self.api("/tmp")
        api.load_config.side_effect=ValueError("private config detail")
        result=readiness.readiness(".",Path("config.json"),self.sha,api,self.host)
        self.assertEqual(result["diagnostic_status"],"FAIL")
        self.assertEqual(result["checks"]["upgrade_plan"]["status"],"NOT_RUN")
        self.assertNotIn("private config detail",str(result))
        api.make_plan.assert_not_called()

    def test_low_disk_and_pending_deployment(self):
        with tempfile.TemporaryDirectory() as folder:
            api=self.api(folder)
            api.require_no_pending.side_effect=RuntimeError("pending")
            with patch.object(readiness.shutil,"disk_usage",return_value=Mock(free=1)):
                result=readiness.readiness(".",Path("config.json"),self.sha,api,self.host)
            self.assertEqual(result["diagnostic_status"],"FAIL")
            self.assertEqual(result["checks"]["pending_marker"]["status"],"FAIL")
            self.assertEqual(result["checks"]["backup_capacity_lower_bound"]["status"],"FAIL")

    def test_wrong_candidate_and_low_memory(self):
        api=self.api("/tmp")
        api.make_plan.return_value={"commit":"b"*40}
        with patch.object(readiness.shutil,"disk_usage",return_value=Mock(free=10*1024*readiness.MIB)):
            result=readiness.readiness(".",Path("config.json"),self.sha,api,
                lambda:{**self.host(),"memory_available_bytes":1})
        self.assertEqual(result["checks"]["host_capacity"]["status"],"FAIL")
        self.assertEqual(result["checks"]["upgrade_plan"]["status"],"FAIL")
        self.assertEqual(result["diagnostic_status"],"FAIL")

    def test_invalid_sha(self):
        with self.assertRaises(ValueError):
            readiness.readiness(".",Path("config.json"),"main")
