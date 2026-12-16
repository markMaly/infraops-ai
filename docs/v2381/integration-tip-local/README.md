# Integration tip-local AUD-R4-08 bind (draft #39 only)

| Field | Value |
|-------|-------|
| **Scope** | Tip-local for Integration candidate PR `#39` |
| **Authoritative release bind** | `docs/v2381/aud-r4-08-v2381-candidate-bind.json` on **main** |
| **BUILD-003** | Agent `24a1031c…` remains authoritative (PARTIAL / HOLD) |
| **This tip-local agent** | Matches `generate_release_agent_v2381()` on the stacked integration tip |
| **Exact** | Untouched |
| **Production** | **NO-GO** |

Feature tip-locals (`phase3-tip-local`, `phase9-tip-local`, …) are retained as feature-PR artifacts.
The AUD-R4-08 harness prefers the tip-local whose `app_py_sha256` matches the current tip generator.
