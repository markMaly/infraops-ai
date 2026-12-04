"""Exercise the actual V2.35 staging chain without contacting infrastructure."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock
import sys
import test_upgrade_v226 as v226
import test_upgrade_v230 as v230

class V235StagingTests(unittest.TestCase):
    def test_chain_from_v230_and_private_outputs(self):
        agent,executor=v230.sources_v230()
        for version in ('231','232'):
            upgrade=v226.load_upgrade(version)
            agent=upgrade.patch_agent(agent)
            executor=upgrade.patch_executor(executor)
        agent=v226.load_upgrade('233').patch_agent(agent)
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)
            (base/'app.py').write_text(agent)
            (base/'executor.py').write_text(executor)
            with mock.patch.object(sys,'argv',['upgrade',str(base/'app.py'),str(base/'executor.py'),str(base/'v234')]):
                v226.load_upgrade('234').main()
            upgrade=v226.load_upgrade('235')
            with mock.patch.object(sys,'argv',['upgrade',str(base/'v234/app.py'),str(base/'v234/executor.py'),str(base/'v235')]):
                upgrade.main()
            staged=(base/'v235/app.py').read_text()
            guard=(base/'v235/executor.py').read_text()
            compile(staged,'app.py','exec')
            compile(guard,'executor.py','exec')
            self.assertIn('"version":"2.35"',staged)
            self.assertIn('def resolver_test_local_backend()',staged)
            self.assertIn('class WorkerSupervisor:',staged)
            self.assertIn('heartbeat=resolver_supervisor_heartbeat_age',staged)
            self.assertIn("globals()['RESOLVER_SUPERVISOR_HEALTH']=supervisor.snapshot",staged)
            self.assertIn('def certificate_health_worker():',staged)
            self.assertIn('def preventive_maintenance_worker():',staged)
            self.assertIn("if self.path=='/maintenance':",staged)
            self.assertIn("if self.path=='/certificate-health':",staged)
            self.assertIn('threading.Thread(target=certificate_health_worker,daemon=True).start()',staged)
            self.assertEqual(guard.count('def cloudflare_diagnostics(q):'),1)
            self.assertIn('if executor_stop_active():',guard)
            self.assertIn('class RollbackSnapshotStore:',guard)
            self.assertIn('def execute_state_bound_repair(',guard)
            self.assertIn('return production_reconciliation_dispatch(q)',guard)
            self.assertNotIn('from .repair_transaction import',guard)
            self.assertEqual((base/'v235/app.py').stat().st_mode & 0o777,0o600)
            with self.assertRaises(ValueError):
                upgrade.patch_agent(staged)
