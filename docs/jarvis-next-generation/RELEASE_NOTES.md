# JARVIS Next Generation — Draft Release Notes

**PR:** draft [#19](https://github.com/markMaly/infraops-ai/pull/19) → `main`  
**Branch:** `feature/jarvis-next-generation`  
**Release version:** 2.38 (feature overlay on merged V2.38 base)  
**Status:** draft only — **do not merge**; no NUC / physical writes

## Operator summary

This draft delivers grounded Command Center UX, Hybrid AI + assistant runtime bridging, evidence-bound briefings (incidents, WAN, twin, control plane, daily), live inventory overlay, versioned learning knowledge, and smart-home capability discovery — all without inventing telemetry or authorizing mutations.

## Highlights

- Hybrid AI Engine preferred from `resolver_ai` via globals-injected bridge (no `from resolver.` in runtime)
- Infrastructure inventory prefers live `/intelligent-discovery` + `/topology` over static catalog fallback
- Versioned operational knowledge; unverified AI suggestions never become executable runbooks
- Smart-home capability matrix (Homebridge optional); writes unsupported; sensitive ops policy-gated
- Daily infrastructure briefing + JARVIS overnight brief panel
- Release artifacts / production config / pyproject aligned to **2.38**; freeze flags remain active in checksum payload

## Explicit non-goals (this draft)

- Production merge / NUC deploy / physical writes
- Online model retraining
- Auto-actuation of locks, heating, cameras, or security
- Overwriting Multi-WAN V10 controllers
- Claiming live hardware verification from simulated/hermetic tests

## Verification

- Hermetic unit tests for new use cases + tip CI (11/11) on feature tip
- Playwright UI E2E remains opt-in (`INFRAOPS_PLAYWRIGHT=1`)
- Live hardware acceptance is **out of band** and must be recorded separately

See `ACCEPTANCE_EVIDENCE.md` and `RELEASE_TRACKER.md` for complete vs residual.
