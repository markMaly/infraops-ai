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
            # Execute only the actual staged approval guard, never the legacy
            # executor bootstrap or a real device operation.
            import ast
            tree=ast.parse(guard)
            decide=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="decide")
            gate=next(n for n in ast.walk(decide) if isinstance(n,ast.If) and "Strict fencing requires a bound device adapter" in ast.unparse(n))
            wrapper=ast.parse("def check(e,action):\\n    pass".replace("\\n","\n"))
            wrapper.body[0].body=[gate,ast.Return(value=ast.Constant("continue"))]
            ns={"production_fence_required":lambda:True}
            exec(compile(ast.fix_missing_locations(wrapper),"approval_guard","exec"),ns)
            for kind in ("enrolled_device_change","monitoring_container_start","routeros","dns","unknown"):
                self.assertEqual(ns["check"]({"kind":kind},"approve")["status"],"blocked")
                self.assertEqual(ns["check"]({"kind":kind},"reject"),"continue")
            self.assertEqual(ns["check"]({"kind":"bound_service_restart"},"approve"),"continue")
            ns["production_fence_required"]=lambda:False
            self.assertEqual(ns["check"]({"kind":"enrolled_device_change"},"approve"),"continue")
            self.assertEqual((base/'v235/app.py').stat().st_mode & 0o777,0o600)
            with self.assertRaises(ValueError):
                upgrade.patch_agent(staged)
