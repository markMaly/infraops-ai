import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from resolver.recovery_readiness import assess_recovery,recovery_collect,recovery_snapshot,recovery_rules

class RecoveryReadinessTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        self.now=100000
        self.rules=[{"device":"core","minimum_copies":2,"max_age_hours":24}]
        self.metadata={"device":"core","latest":[{"file":"a.rsc","sha256":"a"*64,"bytes":10,"modified":99000},{"file":"b.rsc","sha256":"b"*64,"bytes":10,"modified":98000}]}
    def assess(self):
        return assess_recovery("core",self.metadata,2,24,self.now)
    def test_fresh_not_restore_verified(self):
        result=self.assess()
        self.assertEqual(result["status"],"metadata_ready_restore_unverified")
        self.assertFalse(result["restore_verified"])
        self.assertFalse(result["offsite_verified"])
    def test_stale_and_unknown(self):
        for row in self.metadata["latest"]:
            row["modified"]=1
        self.assertEqual(self.assess()["status"],"stale_backup")
        self.metadata["latest"][0].pop("modified")
        self.assertEqual(self.assess()["status"],"freshness_unknown")
    def test_invalid_or_duplicate_backup(self):
        self.metadata["latest"][1]["file"]="a.rsc"
        self.assertEqual(self.assess()["status"],"insufficient_copies")
        self.metadata["device"]="other"
        self.assertEqual(self.assess()["status"],"unavailable")
    def test_collect_and_expire(self):
        self.assertEqual(recovery_snapshot(self.db),[])
        recovery_collect(self.db,self.rules,Mock(return_value=self.metadata),self.now)
        self.assertEqual(recovery_snapshot(self.db,self.now)[0]["assessment"]["valid_exports"],2)
        self.assertEqual(recovery_snapshot(self.db,self.now+1801)[0]["assessment"]["status"],"stale_observation")
        recovery_collect(self.db,self.rules,Mock(side_effect=TimeoutError),self.now+1)
        self.assertEqual(recovery_snapshot(self.db,self.now+1)[0]["assessment"]["status"],"unavailable")
        recovery_collect(self.db,[],Mock(),self.now+2)
        self.assertEqual(recovery_snapshot(self.db,self.now+2),[])
    def test_rules_reject_duplicates_and_path_injection(self):
        for rules in (self.rules*2,[dict(self.rules[0],device="../bad")],[dict(self.rules[0],minimum_copies=11)]):
            with self.assertRaises(ValueError):
                recovery_rules(rules)
