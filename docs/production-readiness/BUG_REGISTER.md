# Bug register

| ID | Pri | Status | Area | Summary | Evidence |
|----|-----|--------|------|---------|----------|
| DNS-REL-001 | P0 | Fixed (software) | DNS quarantine | Historical DNS ledgers blocked all writes with no release path | `dns_operator_release`, `release-dns` CLI |
| PR-AUD-001 | P0 | Fixed (software) | DNS release | Superficial release validation / missing relational checks | `validate_release_record`, digest recompute |
| PR-AUD-002 | P0 | Fixed (software) | DNS reservation | Release could clear quarantine while reservation active | active reservation always blocks |
| PR-AUD-003 | P0 | Fixed (software) | DNS authority | Unauthenticated history as sole release basis | lab/production modes + live_verify |
| AI-JRN-001 | P0 | Fixed (software) | AI journal | Malformed `ai_backend` payloads could be persisted | `resolver_ai_backend_journal_payload` |
| OBS-001 | P1 | Fixed (software) | Soak metrics | Missing jira_reopen/closure, orphaned reservation, executor stop file | `m69_queue_monitor.py` |
| COL-001 | P1 | Fixed (software) | Collector | Queue failure could still publish host resource lines | `m69_collect_once.py` |
| PR-AUD-004 | P1 | Fixed (software) | Cross-site DR | Digest marker alone treated as attestation | signed manifest + artifact SHA256 |
| PR-AUD-005 | P1 | Fixed (software) | AI health | Weak schema / non-monotonic persistence | `normalize_probe`, monotonic upsert |
| PR-AUD-006 | P1 | Fixed (software) | Collector | Config errors outside protected entrypoint | `protected_collect` |
| DR-VER-001 | P1 | Fixed (software) | Cross-site DR | Artifact verifier hook unused by worker | `load_artifact_verifier` |
| AI-HP-001 | P1 | Fixed (software) | AI health | No periodic active local probe | `ai_backend_health.py` |
| CI-001 | P1 | Fixed | CI | Push trigger omitted current fix branches | `resolver-tests.yml` |
| AUTH-INV | P0 | Fixed (software) | Write authority | No complete write-path inventory / reusable gate | `recovery_authority.py` |
| BL-PHYS | P0 | Open (external) | MikroTik | Live CRS328 PoE/port apply stubs | Lab enrollment required |
| BL-RB | P0 | Open (external) | Rollback | Empty production rollback registry | Intentional; lab contracts only |
| BL-MAL | P0 | Open (external) | Malachov | Remote writes NO-GO | Observation HMAC only |
| BUG-230 | P1 | Partial | Multi-site keys | PoE/port ledgers not fully site-scoped | Existing backlog |
| AUD-027 | P2 | Partial | Crash matrix | Deeper interrupt matrix open | Existing backlog |
| PX-SIG-001 | P0 | Fixed (software) | Deploy readiness | `verify_signature or True` PASSed False | `_require_signature` exact True |
| PX-CLI-001 | P0 | Fixed (software) | Deploy readiness | Preflight omitted signature verifier | `--signers` CLI wiring |
| PX-PRD-001 | P0 | Fixed (software) | Post-deploy ready | NOT_CONFIGURED counted as GO | mandatory-by-scope |
| PX-LED-001 | P0 | Fixed (software) | V2.37 ledgers | Missing ledger skip / partial recreate | readiness + ensure_execution_schema |
| PX-STOP-001 | P0 | Fixed (software) | Emergency Stop | Missing/invalid could clear via defaults | fail-closed settings load |
| PR14-OPTMARK | P0 | Fixed (software) | Software recovery | Optional durable_marker callback | mandatory `software_recovery_ledger` |
| PR14-FAILOPEN | P0 | Fixed (software) | Software recovery | `independent_verify is None → True` | missing verifier blocks |
| PR14-FENCESTR | P0 | Fixed (software) | Software recovery | Arbitrary fence strings authorized apply | platform_fences int + reservation |
| PR14-ALWAYS RB | P0 | Fixed (software) | Software recovery | Apply always rolled back | `mode=recovery` vs `rollback_exercise` |
| PR14-ENROLL | P1 | Fixed (software) | Enrollment | Validate-only; no enroll lifecycle | durable enroll/suspend/revoke store |
