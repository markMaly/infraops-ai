# Phase XXIII status — remaining software acceptance

Historical test names below are retained for the audited revision. Current suites: `tests/test_software_recovery_acceptance.py` and `tests/test_software_acceptance_guards.py`.

**Parent HEAD:** `65d52c84fd75ec19e6174daa7d859832b692091d`  
**Software tip:** `6e172d83656b2b0cf8085415d2e12e9905dc8210`  
**Working branch:** `cursor/phase23-autonomous-recovery-fcb8` → PR into `fix/bug-201-202-forward-quarantine` (feeds PR #3)  
**Updated:** 2026-12-10 08:35 CET (Europe/Bratislava)  
**Freeze:** no merge · no NUC deploy · no physical · `PRODUCTION_*` empty

## Software delivered (not docs-only)

| # | Mandate | Implementation | Tests |
|---|---------|----------------|-------|
| 1 | Real external app recovery | `IsolatedExternalApp` HTTP `/recover` + health verify (`phase23_acceptance`) | `test_phase23_acceptance` |
| 2 | Mode 1 + Emergency Stop + fencing | `mode1_emergency_stop_and_fence_gate` | acceptance + coverage |
| 3 | Multi-step DNS→app UDP+TCP | `phase23_dns_transport` + `multi_step_dns_then_external_app` | real socket DNS + HTTP |
| 4 | Enrollment ↔ generated artifact hashes | `bind_enrollment_to_generated_artifacts` (executor SHA-256 bound) | mismatch rejected |
| 5 | Jira generated-runtime stateful HTTP | `IsolatedJiraLifecycle` + `generated_runtime_jira_acceptance` | create→resolve |
| 6 | Incident Memory reuse | `incident_memory_reuse_decision` / `record_incident_memory` | fingerprint reuse blocks new mutation |
| 7 | Adapter inventory (existing APIs) | `adapter_priority` extended (15 assets) | inventory + surface loads |
| 8 | Crash + zero duplicate mutations | `MutationJournal` single-flight | duplicate/crash blocked |
| 9 | Monitoring/UI metrics | readiness + Prometheus + UI cards (mode1/rollback/multi-step/Jira/registries) | metrics tests |
| 10 | Coverage | Phase XXIII surfaces **≥85%** CI gate added; safety **96%**; global **71%** (gate **70** preserved, not lowered) | see below |
| 11 | NUC deploy prep only | `DEPLOYMENT_RUNBOOK.md` Phase XXIII notes | **not executed** |

## Artifact hashes (working tree at authorship)

| Path | SHA256 |
|------|--------|
| `resolver/phase23_acceptance.py` | `131ec6809d47bfa0d1e9df16858d697c7d7c08a7d633ac9e4a0108416cc00c51` |
| `resolver/phase23_dns_transport.py` | `cd34d1e083465cc36649e413a9ce70fbf4c83c59e6f628c6d518160ba24554aa` |
| `resolver/adapter_priority.py` | `dee3327aed08978aa259b3c8ab45c57c7256882f0888077566b50c739a59f7d3` |
| `resolver/readiness_observability.py` | `4e9a763efe492cb2f1448f3bbd810c628326182b85ef1944a32d60cee2524054` |

## Local verification

```text
INFRAOPS_DEPLOYMENT=test python3 -m unittest discover -s tests -p 'test_*.py' -q
→ Ran 2265 tests … OK (skipped=1)

Phase XXIII modules (branch coverage):
  adapter_priority + phase23_* → 87% (≥85% CI gate)

Safety-critical:
  enrollment_lifecycle + worker_diagnostics → 96% (≥95%)

Global resolver/upgrades/scripts:
  71% (CI fail-under=70 preserved; repo-wide ≥85% not claimed — climb continues)
```

## Mutation / registry invariants

- External HTTP recovery: **exactly 1** mutation per dispatch; journal blocks duplicates / crash replay  
- DNS peer verify: **UDP + TCP** required; `production_dns_mutated=False`  
- `PRODUCTION_ROLLBACK_ADAPTERS == {}`  
- `PRODUCTION_MULTI_STEP_PLANS == {}`  
- Physical adapter writes: **NO-GO**

## Remaining NO-GOs (human / physical)

1. Merge PR #3 to `main`  
2. NUC signed deploy of any tip  
3. Filling `PRODUCTION_*`  
4. Live Technitium / MikroTik / QNAP / Malachov / hardware writes  
5. Live Jira SaaS  
6. Genuine 72h soak execution  
7. Repo-wide statement coverage ≥85% (71% measured; gates not lowered)

## Decision

**CONDITIONAL GO** for Phase XXIII hermetic software on CI-green tip. **STOP** for human before merge/deploy/physical/registry fill.
