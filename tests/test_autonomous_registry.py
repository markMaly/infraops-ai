import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from resolver.autonomous_registry import autonomous_catalog,match_registered_runbook,registered_legacy_request
from resolver.repair_transaction import execute_repair_transaction

class RegistryTests(unittest.TestCase):
    def test_only_exact_enrolled_action(self):
        self.assertEqual(match_registered_runbook({"alertname":"InfraOps Alloy stopped","infraops_action":"start_alloy"}),"alloy_start")
        self.assertIsNone(match_registered_runbook({"alertname":"InfraOps Alloy stopped","infraops_action":"shell"}))
        with self.assertRaises(ValueError):
            registered_legacy_request("technitium_service_recovery","a"*64)
        # Alloy is fenced via full_auto_docker_start; legacy incident_runbook minting is closed.
        with self.assertRaises(ValueError):
            registered_legacy_request("alloy_start","a"*64)
        self.assertFalse(any(x.get("automatic_executor_verified") for x in autonomous_catalog()))
    def test_transaction_safe_full_and_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            gates=dict.fromkeys(("registered","parameters_valid","target_authorized","preconditions_passed","verification_available","audit_available","deduplication_acquired","management_access_preserved","attempt_budget_available","rollback_ready"),True)
            gates["emergency_stop"]=False
            apply,verify,rollback,post=Mock(return_value=True),Mock(return_value=False),Mock(return_value=True),Mock(return_value=True)
            operation={"kind":"write","rollback_tested":True}
            args=(db,"attempt","safe",operation,gates,apply,verify,rollback,post,lambda:False)
            self.assertEqual(execute_repair_transaction(*args),"rolled_back")
            self.assertEqual(execute_repair_transaction(*args),"duplicate")
            apply.assert_called_once()
            rollback.assert_called_once()
            self.assertEqual(execute_repair_transaction(db,"safe","safe",{"kind":"write","rollback_tested":False},gates,apply,verify,stop=lambda:False),"blocked")
            self.assertEqual(execute_repair_transaction(db,"full","full",{"kind":"write","rollback_tested":False},gates,lambda:True,lambda:True,stop=lambda:False),"verified")
    def test_ambiguous_dispatch_never_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            gates=dict.fromkeys(("registered","parameters_valid","target_authorized","preconditions_passed","verification_available","audit_available","deduplication_acquired","management_access_preserved","attempt_budget_available","rollback_ready"),True)
            gates["emergency_stop"]=False
            rollback=Mock()
            result=execute_repair_transaction(Path(d)/"db","id","full",{"kind":"write","rollback_tested":True},gates,Mock(side_effect=TimeoutError),Mock(),rollback,Mock(),lambda:False)
            self.assertEqual(result,"uncertain")
            rollback.assert_not_called()
