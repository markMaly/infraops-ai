import tempfile
import unittest
from pathlib import Path
from resolver.topology_changes import topology_track_snapshot,topology_change_history,topology_attachment_candidates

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

    def test_attachment_candidates_current_only_and_no_physical_claim(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            mac="AA:BB:CC:DD:EE:FF"
            topology_track_snapshot(db,"core","arp",[{"address":"192.168.7.36","mac-address":mac}],100)
            topology_track_snapshot(db,"core","fdb",[{"mac-address":mac,"on-interface":"sfp1"}],100)
            topology_track_snapshot(db,"edge","fdb",[{"mac-address":mac,"on-interface":"ether5"}],101)
            candidate=topology_attachment_candidates(db,102)[0]
            self.assertEqual(candidate["addresses"],["192.168.7.36"])
            self.assertEqual(candidate["confidence"],"multiple_observed_ports")
            self.assertFalse(candidate["physical_attachment_verified"])
            topology_track_snapshot(db,"core","fdb",[],103)
            candidate=topology_attachment_candidates(db,104)[0]
            self.assertEqual(candidate["ports"],[{"device":"edge","port":"ether5"}])
            self.assertFalse(candidate["physical_attachment_verified"])
            self.assertEqual(topology_attachment_candidates(db,2000),[])
