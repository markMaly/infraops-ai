import unittest
import tempfile
from pathlib import Path
from resolver.site_architecture import site_architecture_enrollment,resolve_resource_selection,site_architecture_collect,site_architecture_snapshot

class SiteConfigSafetyTests(unittest.TestCase):
    def setUp(self):
        self.sites=[dict(site_id="bernolakovo",display_name="Bernolakovo",role="primary",cidr_hints=["192.168.7.0/24"]),dict(site_id="malachov",display_name="Malachov",role="secondary",cidr_hints=[])]
    def test_invalid_network_and_role(self):
        for cidr in ("999.168.7.0/24","192.168.7.0/99","192.168.7.1/24"):
            with self.assertRaises(ValueError):
                site_architecture_enrollment([dict(self.sites[0],cidr_hints=[cidr]),self.sites[1]])
        with self.assertRaises(ValueError):
            site_architecture_enrollment([dict(self.sites[0],role="secondary"),self.sites[1]])
    def test_same_site_duplicate_and_case_insensitive_hostname(self):
        a=dict(site_id="bernolakovo",resource_kind="device",resource_id="a",address="DNS1.LAN.")
        b=dict(a,resource_id="b",address="dns1.lan")
        self.assertTrue(resolve_resource_selection([a,b],preferred_site="bernolakovo")["selection_blocked"])
        with self.assertRaises(ValueError):
            resolve_resource_selection([a,dict(a,address="other")])
    def test_unknown_site_and_stale_projection(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            with self.assertRaises(ValueError):
                site_architecture_collect(db,self.sites,[dict(site_id="shared",resource_kind="device",resource_id="x")],now=100)
            site_architecture_collect(db,self.sites,[],now=100)
            self.assertTrue(all(x["selection_blocked"] for x in site_architecture_snapshot(db,3701)["sites"]))
