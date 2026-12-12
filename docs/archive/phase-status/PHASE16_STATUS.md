# Phase XVI status — Critical Regression Repair (feature freeze)

**Branch:** `fix/bug-201-202-forward-quarantine`  
**Audited HEAD:** `81d9ed78cc600efcfe019d713c6374d5f45d2a4f` (Phase XV tip that broke CI)  
**Repair tip:** `bc5d22e96d2103c9957b5c12f0e465020c8e6ddb`  
**Feature freeze:** no new features · no merge · no deploy · no physical  
**Updated:** 2026-12-09 Europe/Bratislava

## Scope

Repair Phase XV CI regressions without weakening Phase XV safety contracts
(dict `observed_state`, authoritative fencing, enrollment runtime, verified
terminal evidence). Coverage gates unchanged (`--fail-under=95` enrollment+worker;
`--fail-under=70` readiness+contracts).

## Defects closed

| ID | Defect | Fix |
|----|--------|-----|
| PR16-AUD-001 | Flattened `from . import … as contracts` became `pass` → `NameError` | `__package__`-gated imports; flattened binds `contracts = sys.modules[__name__]` |
| PR16-AUD-002 | Divergent `_connect` collide in flattened app | Renamed ledger helper to `_software_recovery_connect` |
| PR16-AUD-003 | Dataclass exec without `sys.modules` entry | AST runtime harness registers module before exec |
| PR16-AUD-004/005 | Staging finalize rejected string `observed_state` | Independent verify emits observation **dict**; acceptance checks classification inside dict |
| PR16-AUD-006 | Enrollment include 85% < 95%; contracts include 66% < 70% | Meaningful enrollment + contracts regression expansion |

## Decisions

| Gate | Decision |
|------|----------|
| Phase XVI regression repair (software) | **CONDITIONAL GO** pending tip CI |
| Phase XV safety semantics | **Preserved** (not weakened / not allowlisted) |
| Automatic recovery / merge / deploy / physical | **NO_GO** |

## Explicitly not claimed

- Live NUC systemd/docker helper E2E
- Production registry enrollment
- Coverage threshold reductions
- Merge / deploy / physical ops
