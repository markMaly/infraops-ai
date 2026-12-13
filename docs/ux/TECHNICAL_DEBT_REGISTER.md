# JARVIS V2.38 — Frontend Technical Debt Register (Phase A)

**Owner:** Personal Intelligence Center UX (PIC) worker · PR #19 only  
**Sibling owners:** UI gallery harness → `bc-eadd5282` · BUG-FR residual/backend → `bc-674eb910`  
**Updated with tip:** `feature/jarvis-next-generation`

| ID | Sev | Area | Debt | Mitigation plan | Owner |
|----|-----|------|------|-----------------|-------|
| TD-UI-01 | P0 | Visual | Current Command Center look rejected; no approved identity | Phase B concepts → operator pick → Phase C implementation | PIC (this) |
| TD-UI-02 | P1 | Architecture | Monolithic `ui/index.html` (~230KB+) with injected overhaul markers | Keep modules as source; optional later split **after** visual direction | PIC / platform |
| TD-UI-03 | P1 | Nav | Dual click handlers on `[data-page]` → double `navigate` | Fix in Phase C shell rewrite or surgical R8 fix | PIC |
| TD-UI-04 | P1 | Nav | Shared `navQuery` race under rapid navigation | Generation token cancel / queue | PIC |
| TD-UI-05 | P1 | Build | `build_ui.py` sync risk if modules edited without rebuild | Strengthen tests (module == marker slice) | PIC / sibling |
| TD-UI-06 | P1 | Harness | RC-05 gallery auth false-green / login collapse | Harness + stillAuth coordination | **Sibling UI** |
| TD-UI-07 | P2 | Nav | Dead Intelligence/Management `NAV_GROUPS` sections | Remove or render intentionally in IA redesign | PIC |
| TD-UI-08 | P2 | CSS | Collapsed sidebar first-letter hack; no icon system | Icon rail in chosen concept | PIC |
| TD-UI-09 | P2 | API UI | Legacy `/capacity` vs `/capacity-predictions` split brain | Retire legacy formatting paths | PIC + Fixer |
| TD-UI-10 | P2 | Composition | Topology nested inside Infrastructure headers | Single topology surface in IA | PIC |
| TD-UI-11 | P2 | Settings | Mega multi-section Settings without progressive disclosure | IA + personalization model | PIC |
| TD-UI-12 | P2 | Legacy | `v233_smart_ui.py` / extensions not live in SPA | Archive or deliberate re-home | platform |
| TD-UI-13 | P2 | Themes | Accent rainbow without brand lock | Lock tokens in `DESIGN_SYSTEM.md` post-approval | PIC |
| TD-UI-14 | P3 | PWA | SW precache is shell-only (correct) but offline SPA story thin | Phase E perf/offline report | PIC |

### Explicitly not this worker’s debt

- BUG-FR residual protocol/honesty backend fixes (Fixer).
- Gallery CI auth harness (UI sibling) — sync, don’t fight.
- NUC soak, freeze lift, merge to main.
