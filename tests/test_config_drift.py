import tempfile
import unittest
from pathlib import Path
from resolver.config_drift import config_drift_observe,config_drift_history

class DriftTests(unittest.TestCase):
    def test_dedup_and_no_raw_config(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            data={"device":"core","latest":[{"file":"b.rsc","sha256":"a"*64},{"file":"a.rsc","sha256":"b"*64}],"comparison":{"changed":True,"added_lines":2,"removed_lines":1,"raw":"secret"}}
            config_drift_observe(db,"core",data,100)
            config_drift_observe(db,"core",data,200)
            rows=config_drift_history(db,"core",0,300)
            self.assertEqual(len(rows),1)
            self.assertEqual(rows[0]["first_observed"],100)
            self.assertIn(rows[0]["overall_impact"],("limited","elevated","critical","none"))
            self.assertNotIn("secret",str(rows))
            self.assertEqual(config_drift_history(db,"other",0,300),[])
            self.assertEqual(config_drift_history(db,"core",101,300),[])
            config_drift_observe(db,"other",data,300)
            self.assertEqual(len(config_drift_history(db,None,0,400)),1)
