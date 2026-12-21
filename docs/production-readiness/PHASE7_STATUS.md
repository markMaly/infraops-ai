# JARVIS 3.0 Phase 7 — Disaster Recovery & HA (draft)

| Field | Value |
|-------|-------|
| **Status** | **PARTIAL** — hermetic ACCEPTED + INT-005 transactional outbox |
| **Tip** | `14b0a45510474e82e5fea30db4d880803530cf97` |
| **Workstream** | F / INT-005 Durable Disaster Recovery |
| **Base** | `main` (Phase 2 Final PASS / ACCEPTED @ `0e224e19…`) |
| **Production** | **NO-GO** — no physical failover, prod restore, Exact, or NUC writes |
| **When** | 2026-12-21 Europe/Bratislava |

## Hermetic ACCEPTED

| Slice | Status |
|-------|--------|
| Backup / restore contracts | **ACCEPTED** (hermetic) |
| Failover planner (planning only) | **ACCEPTED** (hermetic) |
| HA health projection | **ACCEPTED** (hermetic) |
| Runbook-as-code bind | **ACCEPTED** (hermetic) |
| Site-agent observe posture | **ACCEPTED** (hermetic) |
| EDA event envelopes | **ACCEPTED** (hermetic) |

## INT-005 Durable consistency

| Slice | Status |
|-------|--------|
| Transactional DR state ↔ outbox | **IMPLEMENTED** — single `BEGIN IMMEDIATE`; crash rolls both back |
| Volatile `_pending_events` queue | **REMOVED** — durable `jarvis_dr_outbox` |
| Isolated backup verify + restore rehearsal | **IMPLEMENTED** — private stage + remove; report only |
| Drain fencing | **IMPLEMENTED** — claim/lease/renew/fence then per-row mark |
| Drain to sole EDA bus | **WIRED** — bootstrap drains DR outbox onto existing ADR-005 `EventBusPort` |
| Drain composition label | Honest — sole-bus shape reports `WIRED`; fakes/doubles report `UNWIRED` |
| Already-on-bus ack | Identity match on `event_id` plus type/source/subject/payload; mismatch is not an ack |
| False-ack guard | Path-bearing non-bus doubles cannot skip publish via planted DR sqlite ids |
| Failed drain rows | **IMPLEMENTED** — bounded retry then explicit `dlq` |
| `stage_private` honesty | **IMPLEMENTED** — public emit cannot claim staged; no `_staging_proven` bypass |
| Legacy DR/backup modules | **PARALLEL_NOT_PHASE7_AUTHORITY** — honesty-bind; live NUC claim remains BLOCKED |

## DEPENDENCY_BLOCKED / BLOCKED

| Slice | Status |
|-------|--------|
| Twin site-loss / rehearsal memory / post-restore heal | DEPENDENCY_BLOCKED |
| Physical failover / production restore / live NUC | BLOCKED |

## Honesty

Hermetic ACCEPTED ≠ NUC DR readiness ≠ production GO. Physical failover remains hard-blocked.
