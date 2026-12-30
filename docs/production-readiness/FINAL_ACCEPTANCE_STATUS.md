# Final production acceptance

> **SUPERSEDED (historical PR #3).** Not the PR #19 V2.38 Exact (`sha256:f98a2ed9…` @ bind `9551a72`). See store `docs/pr19-v238-final-acceptance.md`. Production **NO-GO**.
>
> The historical behavioral test below is now `tests/test_deploy_recovery_acceptance.py`.

**Branch:** `fix/bug-201-202-forward-quarantine` (PR #3)  
**Base tip:** `1b44e833ed13043d633beff5e98bb4eeb055d3e9`  
**Freeze:** no merge · no NUC · no physical · `PRODUCTION_*` empty

## Acceptance deltas (behavioral gaps only)

| Gap | Closure |
|-----|---------|
| Auto interrupted-deploy recovery | `reconcile_interrupted_deploy` — clears pending+empty lock when live hashes match originals and `candidate_start_attempted` is false; else fail-closed |
| 1800s SLA | Confirmed in `production.config` `ai` + provider defaults |
| Behavioral E2E | `tests/test_final_acceptance_e2e.py` + deploy recovery tests |
| Hybrid AI 22 E2E | Retained |

## Verdict target

Software **GO** for authorized production deployment after CI green on the acceptance tip — subject to freeze lift, branch-protection UI proof, and live credential/physical acceptance (**NO-GO** until those).
