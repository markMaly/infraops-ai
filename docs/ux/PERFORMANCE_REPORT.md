# PERFORMANCE_REPORT.md — stub (Phase E pending approval)

**Status:** Placeholder. Measure after Phase C implementation.

## As-built notes
- Single large `ui/index.html` parse cost (inline CSS+JS)
- Overview fires parallel `Promise.allSettled` across ~10 endpoints
- Topology canvas is DOM/SVG — watch node count
- PWA: network-only `/` with offline.html fallback (correct; not a perf win)

## Phase E budgets (proposed)
| Metric | Budget |
|--------|--------|
| First contentful home briefing | < 2s on local agent LAN |
| Interaction to route paint | < 100ms chrome swap + honest skeletons |
| Topology 50 nodes interactive | 60fps pan/zoom target |
| Concept static demos | Instant (no network) |
