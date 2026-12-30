# Recovery metrics

Adaptive recovery exports low-cardinality Prometheus text through `render_adaptive_prometheus`. Labels are decision and outcome classes, not incident identifiers.

Grafana dashboard definition: `monitoring/grafana/adaptive-recovery.json`.

Metrics describe stored decisions and outcomes. They do not authorize recovery and they do not replace independent health verification. Missing memory is reported as unavailable rather than as zero successful repairs.
