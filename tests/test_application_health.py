import unittest
from resolver.application_health import application_health,application_health_enrollment

class ApplicationHealthTests(unittest.TestCase):
    def test_fresh_independent_result(self):
        for v,s in [(1,"healthy"),(0,"unhealthy")]:
            self.assertEqual(application_health("app",900,1000,lambda p:(v,999))["status"],s)
    def test_old_or_invalid_samples(self):
        for sample in [(1,900),(1,800),(1,1006),(2,999),(float("nan"),999),(True,999)]:
            self.assertEqual(application_health("app",900,1000,lambda p:sample)["status"],"unknown")
    def test_duplicate_and_invalid_enrollment(self):
        spec={"device":"nuc","probe":"app"}
        self.assertEqual(application_health_enrollment([spec]),{"nuc":"app"})
        for rows in ([spec,spec],[spec,dict(spec,device="other")],[dict(spec,probe='bad"')]):
            with self.assertRaises(ValueError):
                application_health_enrollment(rows)
