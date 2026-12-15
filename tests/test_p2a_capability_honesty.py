"""JARVIS 3.0 P2-A — capability honesty contracts (ID-without-run forbidden)."""
from __future__ import annotations

import tempfile
import time
import unittest

from resolver.application.use_cases.cascade_protection import cascade_protection_precheck
from resolver.application.use_cases.daily_briefing import homepage_daily_brief
from resolver.application.use_cases.hybrid_ai_optimization import hybrid_ai_optimization
from resolver.application.use_cases.unified_infrastructure_context import (
    unified_infrastructure_context,
)
from resolver.domain.contracts.capability import (
    apply_capability_stamp,
    capability_stamp,
    feature_run_record,
    features_extended_from_runs,
    forbid_id_without_run,
    panel_ran,
)


class CapabilityContractTests(unittest.TestCase):
    def test_features_extended_omits_unran_ids(self):
        stamp = capability_stamp(
            [
                feature_run_record("JI-02", ran=True),
                feature_run_record("JI-03", ran=False, unavailable=True, detail="not invoked"),
            ]
        )
        self.assertEqual(stamp["features_extended"], ["JI-02"])
        self.assertEqual(len(stamp["feature_runs"]), 2)
        self.assertIs(stamp["feature_runs"][1]["ran"], False)
        self.assertIs(stamp["feature_runs"][1]["unavailable"], True)

    def test_forbid_id_without_run(self):
        bad = {
            "features_extended": ["JI-03"],
            "feature_runs": [feature_run_record("JI-03", ran=False, unavailable=True)],
        }
        self.assertEqual(forbid_id_without_run(bad), ["id_without_run:JI-03"])
        good = apply_capability_stamp({}, [feature_run_record("JI-06", ran=True)])
        self.assertEqual(forbid_id_without_run(good), [])

    def test_panel_ran_rejects_unavailable(self):
        self.assertFalse(panel_ran({"status": "unavailable", "authority": "none"}))
        self.assertTrue(panel_ran({"feature": "JI-06", "active_wan": "starlink"}))

    def test_ran_cannot_be_unavailable(self):
        with self.assertRaises(ValueError):
            feature_run_record("JI-01", ran=True, unavailable=True)


class FacadeHonestyTests(unittest.TestCase):
    def test_unified_context_without_db_marks_panels_unran(self):
        ctx = unified_infrastructure_context(now=time.time())
        self.assertEqual(forbid_id_without_run(ctx), [])
        for fid in ("JI-02", "JI-03", "JI-07", "JI-08"):
            self.assertNotIn(fid, ctx.get("features_extended") or [])
        runs = {r["id"]: r for r in ctx["feature_runs"]}
        self.assertIs(runs["JI-03"]["ran"], False)
        self.assertIs(runs["JI-03"]["unavailable"], True)
        self.assertEqual(ctx["intelligence"]["learning_policy"]["status"], "unavailable")

    def test_hybrid_does_not_advertise_ji03_as_ran(self):
        out = hybrid_ai_optimization(cloud_configured=False, local_configured=False)
        self.assertEqual(forbid_id_without_run(out), [])
        self.assertNotIn("JI-03", out.get("features_extended") or [])
        self.assertIs(out["feature_runs"][0]["ran"], False)

    def test_cascade_conditional_ji11_ji13(self):
        bare = cascade_protection_precheck()
        self.assertEqual(forbid_id_without_run(bare), [])
        self.assertEqual(bare.get("features_extended") or [], [])
        runs = {r["id"]: r for r in bare["feature_runs"]}
        self.assertIs(runs["JI-11"]["ran"], False)
        self.assertIs(runs["JI-13"]["ran"], False)

        verified = cascade_protection_precheck(
            plan_id="p1",
            expected_probes=["x"],
            observed_probes={"x": "ok"},
        )
        self.assertIn("JI-13", verified["features_extended"])
        self.assertNotIn("JI-11", verified["features_extended"])
        self.assertEqual(forbid_id_without_run(verified), [])

    def test_daily_brief_ji06_ran_without_claiming_unran_panels(self):
        brief = homepage_daily_brief(incidents=[], now=time.time())
        self.assertEqual(forbid_id_without_run(brief), [])
        self.assertIn("JI-06", brief.get("features_extended") or [])
        # No packs → JI-04 not ran.
        self.assertNotIn("JI-04", brief.get("features_extended") or [])
        runs = {r["id"]: r for r in brief["feature_runs"]}
        self.assertIs(runs["JI-04"]["unavailable"], True)


class FeaturesExtendedHelperTests(unittest.TestCase):
    def test_helper_filters(self):
        ids = features_extended_from_runs(
            [
                {"id": "A", "ran": True, "unavailable": False},
                {"id": "B", "ran": False, "unavailable": True},
                {"id": "A", "ran": True, "unavailable": False},
            ]
        )
        self.assertEqual(ids, ["A"])


if __name__ == "__main__":
    unittest.main()
