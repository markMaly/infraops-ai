# M6.9 stability monitoring

Opt-in staging only. Do not deploy or enable recovery automatically from these alerts.

## Configuration
- Import monitoring/grafana/m69-stability.json and select the Prometheus datasource.
- Arrange a dedicated collector to run scripts/m69_resource_monitor.py with explicit container names, absolute database paths and --format prometheus every 60 seconds. Use a private textfile directory and atomically replace the metrics file. Preserve failure status and never synthesize healthy samples. The collector/service integration remains a separate milestone.
- Scrape the resulting endpoint with job label infraops-soak. If using a shared node exporter, adapt the selector to identify only soak-enabled targets.
- Load monitoring/prometheus/m69-stability.rules.yml only during the approved monitoring window. Missing-collector alerts are intentionally active when rules are loaded.
- Route alerts to a staging notification receiver, not to an automatic remediation webhook.
- Validate with promtool check rules monitoring/prometheus/m69-stability.rules.yml and verify dashboard JSON import.
- Independently verify expected resource inventory, scrape freshness, permissions and rule evaluation. Docker access is privileged; do not expose its socket to Grafana or Prometheus.

## Limitations
Growth rules detect rolling one-hour net changes; they do not prove a memory leak or replace the full-duration resource report. A missing individual series or replaced container with the same restart count may need independent identity/inventory checks. The dashboard and rules alone do not provide a collector, worker/queue evidence, or production acceptance. No live monitoring configuration is modified by this commit.
