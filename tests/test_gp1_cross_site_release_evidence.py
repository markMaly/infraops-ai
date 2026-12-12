import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from resolver.distributed_incidents import (
    cross_site_coordination_claim, cross_site_coordination_finish,
    cross_site_coordination_snapshot,
)


class CrossSiteReleaseEvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "coordination.db"
        self.token = cross_site_coordination_claim(self.db, "shared-dns", "incident", 1, now=100)

    def proof(self):
        return dict(dependency="shared-dns", owner="incident", generation=1,
                    token=self.token, quiescent=True, terminal=True,
                    executor_id="remote-executor", evidence_id="evidence", observed=120)

    def finish(self, reader, **changes):
        args = dict(dependency="shared-dns", owner="incident", generation=1,
                    token=self.token, verified_complete=True, proof_reader=reader, now=125)
        args.update(changes)
        return cross_site_coordination_finish(self.db, **args)

    def assert_retained(self):
        self.assertEqual(len(cross_site_coordination_snapshot(self.db)), 1)
        self.assertIsNone(cross_site_coordination_claim(self.db, "shared-dns", "other", 2, now=10000))

    def test_invalid_identity_and_clock_rejected_before_probe(self):
        for changes in ({"generation": True}, {"token": "invalid"}, {"now": float("nan")},
                        {"now": -1}, {"verified_complete": 1}):
            with self.subTest(changes=changes):
                reader = Mock(return_value=self.proof())
                self.assertFalse(self.finish(reader, **changes))
                reader.assert_not_called()
                self.assert_retained()

    def test_verifier_outage_preserves_claim(self):
        self.assertFalse(self.finish(Mock(side_effect=TimeoutError)))
        self.assert_retained()

    def test_invalid_proof_preserves_claim(self):
        for changes in ({"generation": True}, {"observed": 99}, {"observed": -1},
                        {"observed": 131}, {"quiescent": False}, {"token": "a"*32}):
            with self.subTest(changes=changes):
                self.assertFalse(self.finish(Mock(return_value={**self.proof(), **changes})))
                self.assert_retained()

    def test_valid_completion_releases_exact_claim(self):
        self.assertTrue(self.finish(Mock(return_value=self.proof())))
        self.assertEqual(cross_site_coordination_snapshot(self.db), [])

    def test_negative_claim_clock_rejected(self):
        with self.assertRaises(ValueError):
            cross_site_coordination_claim(self.db, "other-resource", "incident", 1, now=-1)
