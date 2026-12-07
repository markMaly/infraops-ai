import unittest
from resolver.worker_diagnostics import worker_monitoring_metrics
class WorkerMetricsTests(unittest.TestCase):
    def test_unknown_and_dead_never_report_responsive(self):
        health={"incident":{"status":"ok","supervision":{"status":"responsive"}},"jira":{"status":"ok","supervision":{"status":"stalled_or_unobservable"}},"dns_worker":{"status":"terminated"}}
        result=worker_monitoring_metrics(health,{"jira":{"count":3,"error_category":"secret-value"}})
        self.assertIn('infraops_worker_responsive{worker="incident"} 1',result)
        self.assertIn('infraops_worker_responsive{worker="jira"} 0',result)
        self.assertIn('infraops_worker_responsive{worker="dns_worker"} 0',result)
        self.assertIn('infraops_worker_failures_total{worker="jira"} 3',result)
        self.assertNotIn("secret-value",result)
