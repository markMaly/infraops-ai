"""Staging Prometheus scrape wiring for workspace cache metrics."""
from pathlib import Path
import unittest

from resolver.infrastructure.monitoring.cache_metrics import cache_metrics_text


ROOT = Path(__file__).resolve().parents[1]


class GrafanaCacheScrapeTests(unittest.TestCase):
    def test_prometheus_scrapes_authenticated_agent_metrics(self):
        prometheus = (ROOT / "staging" / "prometheus" / "prometheus.yml").read_text(encoding="utf-8")
        compose = (ROOT / "staging" / "docker-compose.yml").read_text(encoding="utf-8")
        agent = (ROOT / "staging" / "agent_entrypoint.py").read_text(encoding="utf-8")
        self.assertIn("credentials_file: /etc/prometheus/staging-agent.token", prometheus)
        self.assertIn("metrics_path: /metrics", prometheus)
        self.assertIn("./prometheus/staging-agent.token:/etc/prometheus/staging-agent.token:ro", compose)
        self.assertIn("cache_metrics_text()", agent)
        text = cache_metrics_text()
        self.assertIn("infraops_cache_hits_total", text)
        self.assertIn("infraops_sse_connected_clients", text)
        dashboard = (ROOT / "staging" / "grafana" / "provisioning" / "dashboards" / "json" / "workspace-cache.json").read_text(encoding="utf-8")
        self.assertIn("infraops_cache_hits_total", dashboard)


if __name__ == "__main__":
    unittest.main()
