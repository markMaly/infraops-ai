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
            (base/'app.py').write_text(agent,encoding='utf-8')
            (base/'executor.py').write_text(executor,encoding='utf-8')
            with mock.patch.object(sys,'argv',['upgrade',str(base/'app.py'),str(base/'executor.py'),str(base/'v234')]):
                v226.load_upgrade('234').main()
            upgrade=v226.load_upgrade('235')
            with mock.patch.object(sys,'argv',['upgrade',str(base/'v234/app.py'),str(base/'v234/executor.py'),str(base/'v235')]):
                upgrade.main()
            staged=(base/'v235/app.py').read_text(encoding='utf-8')
            guard=(base/'v235/executor.py').read_text(encoding='utf-8')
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
            self.assertIn("start_observed_worker('certificate_health_worker',certificate_health_worker)",staged)
            # The full V2.34 -> V2.35 staging path must register each worker
            # and each endpoint once, not apply overlapping incremental hooks.
            import re
            workers=re.findall(r"start_observed_worker\('([a-z_]+_worker)',\1\)",staged)
            for name in ("netatmo_heating_worker","smarthome_dependency_worker","hdhomerun_tv_worker","cross_site_dr_worker","maintenance_calendar_worker","infrastructure_evolution_worker","continuous_inspection_worker","recovery_eligibility_worker","mikrotik_router_health_worker","mikrotik_management_path_worker","wan_autonomous_healing_worker","offline_independence_worker","platform_reliability_worker","advanced_diagnostics_worker","operational_memory_advanced_worker","infrastructure_simulation_worker","personal_automation_worker"):
                self.assertEqual(workers.count(name),1,name)
            for route in ("netatmo-heating","smarthome-dependency","hdhomerun-tv","cross-site-dr","maintenance-calendar","infrastructure-evolution","continuous-inspection","recovery-eligibility","mikrotik-router-health","mikrotik-management-path","wan-autonomous","offline-independence","platform-reliability","advanced-diagnostics","operational-memory","infrastructure-simulation","personal-automation"):
                self.assertEqual(staged.count("if self.path=='/"+route+"':"),1,route)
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
            # Execute the actual first statement of the generated RPC dispatcher.
            dispatch=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="dispatch")
            first=next(n for n in dispatch.body if not (isinstance(n,ast.Expr) and isinstance(n.value,ast.Constant) and isinstance(n.value.value,str)))
            self.assertIsInstance(first,ast.If)
            self.assertIn("executor_rpc_admitted",ast.unparse(first))
            wrapper=ast.parse("def check_rpc(q):\n    pass")
            wrapper.body[0].body=[first,ast.Return(value=ast.Constant("continue"))]
            from resolver import executor_guard
            ns={"executor_rpc_admitted":executor_guard.executor_rpc_admitted}
            exec(compile(ast.fix_missing_locations(wrapper),"rpc_guard","exec"),ns)
            with mock.patch.object(executor_guard,"executor_multi_quarantine_active",return_value=True):
                for op in ("ssh_read","ubuntu_read","incident_runbook","full_auto_service_start","propose_bound_ssh_service_restart","unknown"):
                    self.assertEqual(ns["check_rpc"]({"_ui":op})["status"],"blocked")
                for op in ("multi_repair_audit","multi_repair_reconcile","multi_repair","routeros_topology_read","list"):
                    self.assertEqual(ns["check_rpc"]({"_ui":op}),"continue")
                for bad in (None,[],{},{"_ui":[]},{"_ui":42}):
                    self.assertEqual(ns["check_rpc"](bad)["status"],"blocked")
            with mock.patch.object(executor_guard,"executor_multi_quarantine_active",return_value=False):
                with mock.patch.dict("os.environ",{"INFRAOPS_REQUIRE_DEVICE_FENCING":"1"}):
                    for op in ("incident_runbook","ssh_read","propose_routeros_command","unknown"):
                        self.assertEqual(ns["check_rpc"]({"_ui":op})["status"],"blocked")
                    for op in ("full_auto_docker_start","full_auto_service_start","multi_repair_readiness"):
                        self.assertEqual(ns["check_rpc"]({"_ui":op}),"continue")
                with mock.patch.dict("os.environ",{"INFRAOPS_REQUIRE_DEVICE_FENCING":"0"},clear=False):
                    self.assertEqual(ns["check_rpc"]({"_ui":"ssh_read"}),"continue")
                    self.assertEqual(ns["check_rpc"]({"_ui":"incident_runbook"})["status"],"blocked")
                    self.assertEqual(ns["check_rpc"]({"_ui":"propose_routeros_command"})["status"],"blocked")
                with mock.patch.dict("os.environ",{"INFRAOPS_REQUIRE_DEVICE_FENCING":"0","INFRAOPS_ALLOW_UNFENCED_WRITES":"1"},clear=False):
                    self.assertEqual(ns["check_rpc"]({"_ui":"incident_runbook"}),"continue")
            stop_gate=dispatch.body[dispatch.body.index(first)+1]
            self.assertIn("executor_rpc_stop_admitted",ast.unparse(stop_gate))
            wrapper=ast.parse("def check_stop(q):\n    pass")
            wrapper.body[0].body=[stop_gate,ast.Return(value=ast.Constant("continue"))]
            ns={"executor_rpc_stop_admitted":executor_guard.executor_rpc_stop_admitted}
            exec(compile(ast.fix_missing_locations(wrapper),"rpc_stop_guard","exec"),ns)
            for stop_value in (True,None):
                with mock.patch.object(executor_guard,"unified_executor_stop_active",return_value=stop_value):
                    for op in ("full_auto_service_start","full_auto_docker_start","full_auto_poe_cycle","full_auto_port_bounce","multi_repair","forward_recovery_step","propose_bound_ssh_service_restart","incident_runbook","unknown"):
                        self.assertEqual(ns["check_stop"]({"_ui":op})["status"],"blocked",op)
                    for op in ("list","routeros_topology_read","multi_repair_audit"):
                        self.assertEqual(ns["check_stop"]({"_ui":op}),"continue",op)
            with mock.patch.object(executor_guard,"unified_executor_stop_active",side_effect=OSError):
                self.assertEqual(ns["check_stop"]({"_ui":"forward_recovery_step"})["status"],"blocked")
            with mock.patch.object(executor_guard,"unified_executor_stop_active",return_value=False),mock.patch.object(executor_guard,"executor_distributed_quarantine_active",return_value=False):
                self.assertEqual(ns["check_stop"]({"_ui":"full_auto_service_start"}),"continue")
            manual=next(n for n in ast.walk(decide) if isinstance(n,ast.If) and "Multi-step write quarantine active" in ast.unparse(n))
            wrapper=ast.parse("def check_manual(action):\n    pass")
            wrapper.body[0].body=[manual,ast.Return(value=ast.Constant("continue"))]
            ns={"executor_multi_quarantine_active":lambda:True}
            exec(compile(ast.fix_missing_locations(wrapper),"manual_gate","exec"),ns)
            self.assertEqual(ns["check_manual"]("approve")["status"],"blocked")
            self.assertEqual(ns["check_manual"]("reject"),"continue")
            # BUG-227: staged app must keep unique top-level defs (legacy
            # allowlisted overlaps only) and retain critical symbols (prefer AST).
            staged_tree=ast.parse(staged)
            handler=next(n for n in staged_tree.body if isinstance(n,ast.ClassDef) and n.name=="Handler")
            auth=next(n for n in handler.body if isinstance(n,ast.FunctionDef) and n.name=="application_admin_authorized")
            ns={"os":__import__("os")}
            exec(compile(ast.fix_missing_locations(ast.Module(body=[auth],type_ignores=[])),"api_guard","exec"),ns)
            from email.message import Message
            h=mock.Mock()
            h.valid.return_value=True
            h.headers=Message()
            with mock.patch.dict("os.environ",{"INFRAOPS_INTEGRATION_ADMIN_TOKEN":"x"*32}):
                self.assertFalse(ns["application_admin_authorized"](h))
                h.headers["Authorization"]="Bearer "+"x"*32
                self.assertTrue(ns["application_admin_authorized"](h))
                h.headers["Authorization"]="Bearer "+"x"*32
                self.assertFalse(ns["application_admin_authorized"](h))
            get=next(n for n in handler.body if isinstance(n,ast.FunctionDef) and n.name=="do_GET")
            post=next(n for n in handler.body if isinstance(n,ast.FunctionDef) and n.name=="do_POST")
            self.assertIn("application_admin_authorized",ast.unparse(get.body[0]))
            self.assertIn("application_admin_authorized",ast.unparse(get.body[2]))
            self.assertIn("application_admin_authorized",ast.unparse(post.body[1]))

            top_names=[]
            for node in staged_tree.body:
                if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
                    top_names.append(node.name)
            allowlist={
                "_ingest","alert_evidence","device_rpc","healing_worker",
                "incident_worker","incidents_list","km_context","locate_host",
            }
            duplicates=sorted({name for name in top_names if top_names.count(name)>1 and name not in allowlist})
            self.assertEqual(duplicates,[],f"duplicate top-level names: {duplicates}")
            symbol_names=set(top_names)
            for required in ("remote_site_agent_snapshot","mikrotik_poe_snapshot","resolver_jira_worker","poe_write_accepted","port_write_accepted","mikrotik_physical_write_accepted","operator_config_request"):
                self.assertGreaterEqual(staged.count(required),1,required)
                self.assertIn(required,symbol_names,required)
            self.assertGreaterEqual(staged.count("if self.path=='/operator-config':"),1)
            if sys.platform != "win32":
                self.assertEqual((base/'v235/app.py').stat().st_mode & 0o777,0o600)
            with self.assertRaises(ValueError):
                upgrade.patch_agent(staged)
