import tempfile
import unittest
from pathlib import Path
from resolver.topology_changes import topology_track_snapshot,topology_change_history

class TopologyChangeTests(unittest.TestCase):
    def test_baseline_changes_and_absence(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            row={"address":"192.168.7.1","mac-address":"AA:BB:CC:DD:EE:FF"}
            topology_track_snapshot(db,"core","arp",[row],100)
            self.assertEqual(topology_change_history(db),[])
            topology_track_snapshot(db,"core","arp",[],200)
            self.assertEqual(topology_change_history(db),[])
            topology_track_snapshot(db,"core","arp",[dict(row,**{"mac-address":"AA:BB:CC:DD:EE:00"})],300)
            self.assertEqual(topology_change_history(db)[0]["change_type"],"mapping_changed")
            topology_track_snapshot(db,"core","arp",[row],250)
            self.assertEqual(len(topology_change_history(db)),1)
            topology_track_snapshot(db,"core","arp",[dict(row,address="192.168.7.2")],400)
            self.assertEqual(topology_change_history(db)[0]["change_type"],"new_observation")
