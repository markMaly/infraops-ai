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


    def test_reciprocal_switch_uplink_and_unverified_endpoint(self):
        from resolver.topology_changes import topology_port_evidence
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            mac="AA:BB:CC:DD:EE:FF"
            def neighbor(peer,port):
                return {"identity":peer,"interface":port,"mac-address":"00:11:22:33:44:55","discovered-by":"lldp"}
            topology_track_snapshot(db,"core","neighbors",[neighbor("edge","sfp1")],100)
            topology_track_snapshot(db,"edge","neighbors",[neighbor("core","sfp2")],100)
            topology_track_snapshot(db,"core","fdb",[{"mac-address":mac,"on-interface":"sfp1"}],101)
            topology_track_snapshot(db,"edge","fdb",[{"mac-address":mac,"on-interface":"ether5"}],101)
            def evidence():
                return topology_port_evidence(db,topology_attachment_candidates(db,102),102)[0]
            result=evidence()
            self.assertEqual(result["ports"][0]["role"],"observed_switch_uplink")
            self.assertEqual(result["likely_attachment"]["port"],"ether5")
            self.assertFalse(result["physical_attachment_verified"])
            topology_track_snapshot(db,"edge","neighbors",[],102)
            self.assertIsNone(evidence()["likely_attachment"])
            self.assertEqual(evidence()["ports"][0]["role"],"possible_switch_uplink")

    def test_missing_neighbor_evidence_never_elects_port(self):
        from resolver.topology_changes import topology_port_evidence
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            topology_track_snapshot(db,"edge","fdb",[{"mac-address":"AA:BB:CC:DD:EE:FF","on-interface":"ether5"}],100)
            result=topology_port_evidence(db,topology_attachment_candidates(db,101),101)[0]
            self.assertIsNone(result["likely_attachment"])
            self.assertEqual(result["ports"][0]["role"],"neighbor_evidence_unavailable")
            self.assertFalse(result["physical_attachment_verified"])
