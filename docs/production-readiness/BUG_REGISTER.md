# Bug register

| ID | Pri | Status | Area | Summary | Evidence |
|----|-----|--------|------|---------|----------|
| DNS-REL-001 | P0 | Fixed (software) | DNS quarantine | Historical DNS ledgers blocked all writes with no release path | `dns_operator_release`, `release-dns` CLI |
| AI-JRN-001 | P0 | Fixed (software) | AI journal | Malformed `ai_backend` payloads could be persisted | `resolver_ai_backend_journal_payload` |
| OBS-001 | P1 | Fixed (software) | Soak metrics | Missing jira_reopen/closure, orphaned reservation, executor stop file | `m69_queue_monitor.py` |
| COL-001 | P1 | Fixed (software) | Collector | Queue failure could still publish host resource lines | `m69_collect_once.py` |
| DR-VER-001 | P1 | Fixed (software) | Cross-site DR | Artifact verifier hook unused by worker | `load_artifact_verifier` |
| AI-HP-001 | P1 | Fixed (software) | AI health | No periodic active local probe | `ai_backend_health.py` |
| CI-001 | P1 | Fixed | CI | Push trigger omitted current fix branches | `resolver-tests.yml` |
| BL-PHYS | P0 | Open (external) | MikroTik | Live CRS328 PoE/port apply stubs | Lab enrollment required |
| BL-RB | P0 | Open (external) | Rollback | Empty production rollback registry | Intentional until lab contracts |
| BL-MAL | P0 | Open (external) | Malachov | Remote writes NO-GO | Observation HMAC only |
| BUG-230 | P1 | Partial | Multi-site keys | PoE/port ledgers not fully site-scoped | Existing backlog |
| AUD-027 | P2 | Partial | Crash matrix | Deeper interrupt matrix open | Existing backlog |
