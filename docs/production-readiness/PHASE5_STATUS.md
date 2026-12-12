# Phase V status — Stabilization and release candidate completion

Branch: `fix/bug-201-202-forward-quarantine`  
Manual baseline: `b79cb1d43af92bb78c56df88957b3bb57653c719`  
Verified green CI (pre-AUD-004): `03116e33b6700b16d2027f491be4f05a20951291` / tip `b79cb1d`  
Feature freeze: ACTIVE · Production writes: NO-GO · 72h soak: SKIPPED

| Task | Status | Notes |
|------|--------|-------|
| PR5-AUD-001 DNS fail-open | Implemented + CI green | Real UDP/TCP canary; exceptions never healthy |
| PR5-AUD-002 False-positive acceptance | Implemented + CI green | HTTP success requires matching verification evidence |
| PR5-AUD-003 Unverified closure | Implemented + CI green | Close is acknowledgement of verified resolved only |
| PR5-AUD-004 Atomic execution admission | Implemented + polished | CAS claim; finalize requires `state='executing'`; history ledger |
| Durable multi-step markers | Implemented (pending CI) | Executing marker committed before external mutation |
| PR5-AUD-005 External recovery target | Implemented (pending CI) | `staging/recovery_target.py` + HTTP transport; agent mutates observed resource |
| PR5-AUD-006 Staging network isolation | Open | Compose/egress audit |
| PR5-AUD-007 Monitoring connectivity | Implemented (pending CI) | Prometheus/Grafana/exporter listen on container network |
| PR5-AUD-008 Jira outbox correctness | Implemented (pending CI) | pending→claimed→dispatching→confirmed/ambiguous/retryable |
| PR5-AUD-009 Real DB restore | Open | Actual backup/restore scenario J |
| PR5-AUD-010 Real process crash | Open | Terminate after durable marker |

## Next implementation cursor

1. Green CI for AUD-004 changes.
2. Controlled external recovery target with mutation counter.
3. Staging agent uses target for scenario A (not in-memory only).
4. Jira outbox ambiguous-outcome states.
5. Backup/restore + crash acceptance harness.
