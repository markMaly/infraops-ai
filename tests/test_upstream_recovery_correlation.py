"""Correlate multi-app alerts upstream and suppress duplicate restarts."""
from __future__ import annotations

import unittest

from resolver.root_cause import multi_app_correlation_plan, prioritize_due_cases
from resolver.root_cause_discovery import discover_root_causes


class UpstreamRecoveryCorrelationTests(unittest.TestCase):
    def event(self, ident, device, started=100, status="firing", phase="diagnosing"):
        return dict(
            id=ident,
            device=device,
            started=started,
            grafana=status,
            phase=phase,
            generation=1,
            next_at=started,
            attempts=0,
            operation=None,
        )

    def test_multi_app_alerts_map_to_one_upstream(self):
        # DNS + app + monitoring all fire after core router — one enrolled upstream.
        cases = [
            self.event("core", "router", 100, phase="resolving"),
            self.event("dns", "dns1", 110),
            self.event("app", "app1", 115),
            self.event("mon", "alloy", 120),
        ]
        deps = {"dns1": ["router"], "app1": ["router"], "alloy": ["router"]}
        plan = multi_app_correlation_plan(cases, deps, now=130)
        self.assertEqual(plan["authority"], "none")
        self.assertTrue(plan["suppress_duplicate_downstream_restarts"])
        self.assertFalse(plan["restart_all_downstream"])
        self.assertEqual(plan["authorized_mutations"], [])
        self.assertEqual(plan["upstream_first"], ["core"])
        child_ids = {row["incident"] for row in plan["deferred_children"]}
        self.assertEqual(child_ids, {"dns", "app", "mon"})
        self.assertTrue(all(row["authorized_restart"] is False for row in plan["deferred_children"]))
        self.assertTrue(all(row["defer_first_write"] is True for row in plan["deferred_children"]))

    def test_upstream_scheduled_before_children(self):
        cases = [
            self.event("child-a", "app1", 110, phase="diagnosing"),
            self.event("parent", "router", 100, phase="resolving"),
            self.event("child-b", "dns1", 112, phase="diagnosing"),
        ]
        deps = {"app1": ["router"], "dns1": ["router"]}
        plan = multi_app_correlation_plan(cases, deps, now=130)
        ordered = prioritize_due_cases(cases, plan["correlations"])
        self.assertEqual(ordered[0]["id"], "parent")

    def test_discovery_never_authorizes_restart_all_downstream(self):
        enrollment = [
            {"incident_id": "app", "device": "app1", "symptom": "down"},
            {"incident_id": "dns", "device": "dns1", "symptom": "nxdomain"},
        ]
        cases = [
            self.event("router", "core", 100),
            self.event("app", "app1", 110),
            self.event("dns", "dns1", 112),
        ]
        deps = {"app1": ["core"], "dns1": ["core"]}
        evidence = {
            "app": {"topology": {"upstream_failed": True, "upstream_device": "core"}, "metrics": {}},
            "dns": {"topology": {"upstream_failed": True, "upstream_device": "core"}, "metrics": {}},
        }
        result = discover_root_causes(enrollment, cases, deps, evidence, now=130)
        self.assertFalse(result["restart_all_downstream"])
        self.assertEqual(result["authority"], "none")
        for row in result["discoveries"]:
            self.assertFalse(row["restart_all_downstream"])
            self.assertEqual(row.get("root_cause_device"), "core")


if __name__ == "__main__":
    unittest.main()
