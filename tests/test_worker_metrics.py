import io
import unittest
from contextlib import redirect_stdout

from resolver.worker_diagnostics import (
    log_worker_failure,
    sanitize_fields,
    worker_failure_snapshot,
    worker_monitoring_metrics,
)


class WorkerMetricsTests(unittest.TestCase):
    def test_unknown_and_dead_never_report_responsive(self):
        health = {
            "incident": {"status": "ok", "supervision": {"status": "responsive"}},
            "jira": {"status": "ok", "supervision": {"status": "stalled_or_unobservable"}},
            "dns_worker": {"status": "terminated"},
            "Bad-Name": {"status": "ok", "supervision": {"status": "responsive"}},
        }
        result = worker_monitoring_metrics(
            health,
            {
                "jira": {"count": 3, "error_category": "secret-value"},
                "dns_worker": {"count": "bad"},
            },
        )
        self.assertIn('infraops_worker_responsive{worker="incident"} 1', result)
        self.assertIn('infraops_worker_responsive{worker="jira"} 0', result)
        self.assertIn('infraops_worker_responsive{worker="dns_worker"} 0', result)
        self.assertIn('infraops_worker_failures_total{worker="jira"} 3', result)
        self.assertNotIn("secret-value", result)
        self.assertNotIn("Bad-Name", result)
        self.assertNotIn('infraops_worker_failures_total{worker="dns_worker"}', result)

    def test_sanitize_strips_sensitive_and_non_scalars(self):
        cleaned = sanitize_fields(
            {
                "api_key": "leak",
                "token_value": "x",
                "attempt": 2,
                "blob": {"nested": True},
            }
        )
        self.assertNotIn("api_key", cleaned)
        self.assertNotIn("token_value", cleaned)
        self.assertEqual(cleaned["attempt"], 2)
        self.assertEqual(cleaned["blob"], "dict")

    def test_log_worker_failure_snapshot_sanitized(self):
        try:
            raise RuntimeError("do-not-log-secret-password")
        except RuntimeError as exc:
            buf = io.StringIO()
            with redirect_stdout(buf):
                log_worker_failure("jira", exc, api_key="secret", attempt=1)
            text = buf.getvalue()
        self.assertNotIn("do-not-log-secret-password", text)
        self.assertNotIn("secret", text)
        snap = worker_failure_snapshot()
        self.assertIn("jira", snap)
        self.assertEqual(snap["jira"]["error_category"], "RuntimeError")
        self.assertGreaterEqual(snap["jira"]["count"], 1)
