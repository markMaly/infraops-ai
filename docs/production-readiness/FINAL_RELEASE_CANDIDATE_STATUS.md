# Final release candidate

**Branch:** `fix/bug-201-202-forward-quarantine` (PR #3)  
**Base tip:** `df11bbaaeef407bd74aadb07c68f49fd725c6898`  
**Result target:** `FINAL_RELEASE_CANDIDATE_READY`  
**Freeze:** no merge · no NUC · no physical · no `PRODUCTION_*` fill (**NO-GO** until lift)

## Scope

Playwright E2E (usability + Deployment Center + regression), screenshots, CI green on the RC tip. No new product features beyond release-candidate proof.

## Evidence surfaces

| Surface | Path |
| --- | --- |
| Hermetic regression | `tests/test_final_release_candidate.py` |
| Playwright E2E | `tests/test_final_release_candidate_playwright.py` |
| Mock agent | `scripts/ui_mock_server.py` |
| Deps | `requirements-ui-e2e.txt` |
| Store evidence | `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/internal/final-release-candidate-evidence.md` |

## Freeze

Software may reach **FINAL_RELEASE_CANDIDATE_READY**. Merge / NUC / physical / `PRODUCTION_*` fill remain **NO-GO**.
