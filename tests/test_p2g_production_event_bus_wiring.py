"""P2-G production-path EDA wiring — proves bus stack is not sandbox-only."""
from __future__ import annotations

import ast
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ProductionEventBusWiringTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "prod-eda.db")

    def tearDown(self):
        self.tmp.cleanup()

    def test_bootstrap_application_uses_wire_event_bus_stack(self):
        from resolver.bootstrap.wiring import bootstrap_application
        from resolver.infrastructure.persistence.sqlite_event_bus import (
            EventBusDispatcher,
            SqliteEventBus,
        )

        boot = bootstrap_application(
            environ={
                "INFRAOPS_DEPLOYMENT": "test",
                "INFRAOPS_EVENT_BUS_DB": self.db,
            }
        )
        self.assertTrue(boot.ok)
        self.assertFalse(boot.authorize_mutation)
        stack = boot.event_bus_stack
        self.assertIsInstance(stack, dict)
        self.assertTrue(stack["wired"])
        self.assertTrue(stack["production_path"])
        self.assertFalse(stack["sandbox"])
        self.assertEqual(stack.get("wired_via"), "wire_event_bus_stack")
        self.assertIsInstance(stack["event_bus"], SqliteEventBus)
        self.assertIsInstance(stack["dispatcher"], EventBusDispatcher)
        self.assertFalse(stack["physical_writes"])
        self.assertFalse(stack["execution_authorization"])
        self.assertIsNotNone(boot.runtime_ports)
        self.assertFalse(boot.runtime_ports.allow_physical_writes)
        self.assertIsNotNone(boot.runtime_ports.event_bus_factory)

    def test_agent_main_build_container_wires_production_bus(self):
        from resolver.bootstrap import agent_main

        container = None
        # Avoid mutating process-wide env permanently.
        import os

        prev = {
            k: os.environ.get(k)
            for k in ("INFRAOPS_DEPLOYMENT", "INFRAOPS_EVENT_BUS_DB", "INFRAOPS_ALLOW_PHYSICAL_WRITES")
        }
        try:
            os.environ["INFRAOPS_DEPLOYMENT"] = "test"
            os.environ["INFRAOPS_EVENT_BUS_DB"] = self.db
            os.environ.pop("INFRAOPS_ALLOW_PHYSICAL_WRITES", None)
            container = agent_main.build_container()
        finally:
            for key, value in prev.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

        self.assertIsNotNone(container)
        self.assertTrue(container.event_bus_stack["wired"])
        tick = container.event_bus_tick(
            discovery_observations=[{"hostname": "nuc1", "status": "up"}],
            now=1.0,
        )
        self.assertTrue(tick["ok"])
        self.assertTrue(tick["production_path"])
        self.assertFalse(tick["sandbox"])
        self.assertTrue(tick["bus"])
        self.assertEqual(tick.get("wired_via"), "wire_event_bus_stack")
        self.assertTrue(tick["projection"]["bus"])
        self.assertFalse(tick["physical_writes"])
        self.assertFalse(tick["execution_authorization"])
        self.assertGreaterEqual(len(tick["projection"]["published"]), 1)

    def test_bootstrap_production_event_bus_refuses_physical_writes_env(self):
        from resolver.bootstrap.phase2_wiring import bootstrap_production_event_bus

        out = bootstrap_production_event_bus(
            database=self.db,
            environ={
                "INFRAOPS_DEPLOYMENT": "test",
                "INFRAOPS_ALLOW_PHYSICAL_WRITES": "1",
            },
        )
        self.assertFalse(out["ok"])
        self.assertFalse(out["wired"])
        self.assertEqual(out["reason"], "physical_writes_forbidden_on_event_bus_bootstrap")
        self.assertFalse(out["physical_writes"])

    def test_continuous_worker_producer_uses_project_infrastructure_events(self):
        from resolver.bootstrap.phase2_wiring import wire_event_bus_stack
        from resolver.application.workers.continuous_adapters import continuous_worker_adapter_tick

        stack = wire_event_bus_stack(self.db, worker_id="prod-worker")
        tick = continuous_worker_adapter_tick(
            cases=[],
            event_bus=stack["event_bus"],
            now=42.0,
        )
        self.assertTrue(tick["bus"])
        self.assertIsInstance(tick["event_projection"], dict)
        self.assertTrue(tick["event_projection"]["bus"])
        self.assertFalse(tick["physical_writes"])
        self.assertFalse(tick["execution_authorization"])
        self.assertFalse(tick["authorize_mutation"])
        drained = stack["event_bus"].drain_outbox()
        self.assertFalse(drained["physical_writes"])

    def test_runtime_integration_schedule_passes_bus_to_producer(self):
        from resolver.application.orchestration.runtime_integration import (
            continuous_worker_mode1_schedule,
        )
        from resolver.bootstrap.phase2_wiring import wire_event_bus_stack

        stack = wire_event_bus_stack(self.db)
        result = continuous_worker_mode1_schedule(
            cases=[],
            event_bus=stack["event_bus"],
            now=7.0,
        )
        self.assertTrue(result["bus"])
        self.assertIn("adapter_tick", result)
        self.assertTrue(result["adapter_tick"]["bus"])
        self.assertTrue(result["event_projection"]["bus"])
        self.assertFalse(result["physical_writes"])

    def test_event_bus_runtime_application_module_has_no_infrastructure_imports(self):
        path = ROOT / "resolver" / "application" / "orchestration" / "event_bus_runtime.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                self.assertFalse(
                    node.module.startswith("resolver.infrastructure"),
                    msg=f"application must not import infrastructure: {node.module}",
                )
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertFalse(
                        alias.name.startswith("resolver.infrastructure"),
                        msg=alias.name,
                    )

    def test_upgrade_embed_includes_event_bus_runtime(self):
        text = (ROOT / "upgrades" / "upgrade-infraops-v238.py").read_text(encoding="utf-8")
        self.assertIn("application/orchestration/event_bus_runtime", text)

    def test_unconfigured_database_is_fail_closed_not_sandbox(self):
        from resolver.bootstrap.wiring import bootstrap_application

        boot = bootstrap_application(environ={"INFRAOPS_DEPLOYMENT": "test"})
        self.assertTrue(boot.ok)
        self.assertIsInstance(boot.event_bus_stack, dict)
        self.assertFalse(boot.event_bus_stack["wired"])
        self.assertTrue(boot.event_bus_stack["production_path"])
        self.assertFalse(boot.event_bus_stack["sandbox"])
        tick = boot.event_bus_tick()
        self.assertFalse(tick["ok"])
        self.assertEqual(tick["reason"], "event_bus_not_wired")
        self.assertFalse(tick["physical_writes"])


if __name__ == "__main__":
    unittest.main()
