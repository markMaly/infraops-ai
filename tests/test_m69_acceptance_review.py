import json
from pathlib import Path
import tempfile
import unittest
from scripts import m69_acceptance_review as review
from test_m69_stability_orchestrator import sample


class AcceptanceTests(unittest.TestCase):
    config={"containers":["agent"],"databases":["/tmp/test.db"],"queue_database":"/tmp/test.db"}
    sha="a"*40

    def write(self,root,rows):
        (root/"samples.jsonl").write_text("".join(json.dumps(r)+"\n" for r in rows))

    def test_complete_resources_never_authorize_release(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            self.write(root,[sample(t) for t in range(0,review.DURATION+1,60)])
            result=review.review(root,self.config,self.sha)
            self.assertEqual(result["gates"]["resource_soak"],"PASS")
            self.assertFalse(result["release_authorized"])
            self.assertFalse(result["provenance_verified"])
            self.assertEqual(result["decision"],"NO_GO")

    def test_short_or_missing_evidence(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            (root/"report.json").write_text('{"status":"PASS"}')
            self.assertEqual(review.review(root,self.config,self.sha)["gates"]["resource_soak"],"INVALID_OR_MISSING")
            self.write(root,[sample(0),sample(60)])
            self.assertEqual(review.review(root,self.config,self.sha)["gates"]["resource_soak"],"INCOMPLETE")

    def test_gap_and_invalid_revision(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            self.write(root,[sample(0),sample(review.DURATION)])
            self.assertEqual(review.review(root,self.config,self.sha)["gates"]["resource_soak"],"FAIL")
            with self.assertRaises(ValueError):
                review.review(root,self.config,"main")
