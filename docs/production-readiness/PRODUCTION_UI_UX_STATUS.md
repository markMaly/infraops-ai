# Production UI/UX overhaul

**Branch:** `fix/bug-201-202-forward-quarantine` (PR #3)  
**Result target:** `PRODUCTION_UI_UX_READY`  
**Freeze:** no merge · no NUC · no physical · no `PRODUCTION_*` fill

## Architecture

| Layer | Path |
| --- | --- |
| Embeddable SPA (upgrade source of truth) | `ui/index.html` |
| Modular overhaul sources | `ui/modules/ux-overhaul.js`, `ui/modules/ux-overhaul.css` |
| Assembler | `scripts/build_ui.py` |
| Screenshot harness | `scripts/ui_ux_screenshots.py` |
| Hermetic acceptance | `tests/test_production_ui_ux.py` |

No parallel frontend, resolver, or AI engine. Existing agent APIs and transport contracts are preserved.

## Navigation

Desktop sidebar: Overview · Infrastructure · Incidents · JARVIS AI · Automations · Integrations · Deployment · Settings  

Mobile bottom nav: Overview · Infra · Incidents · JARVIS · More (secondary primary destinations one tap away)

Deep links, hash routing, filters (`navQuery`), themes (system/light/dark/oled), and `infraops.workspace.v1` preferences remain.

## Workspaces delivered

1. **Overview** — actionable widgets (health, incidents, critical alerts, resolving mode, AI mode, WAN/DNS, pending actions, deployment, repairs) + layout customization  
2. **Infrastructure** — unified device inventory (required fleet), grouping filters, per-device detail panel, live evidence chips  
3. **Incidents** — phase rail, timeline, blockers, recurrence, Jira hint, evidence journal  
4. **JARVIS AI** — Assistant + AI control tabs (six modes, budgets, model registry, safety copy)  
5. **Automations** — emergency stop, mode explanation, runbooks, approvals/automation snapshot  
6. **Integrations** — guided wizard chrome + existing secret-safe credential flows  
7. **Deployment** — status from `/ready`+/`health`, stage checklist, SHA acknowledgement; host mutate remains signed `install.sh` (freeze holds)  
8. **Settings** — categorized sections with settings search  

Global search / ⌘K catalog covers pages, actions, devices, deploy, emergency stop, budgets, knowledge.

## Security preserved

- Same-origin `request()` with `redirect:'error'`, public-path token strip, in-memory admin Bearer  
- Integration secrets never echoed  
- Service worker caches public shell only  

## Acceptance

| Check | Evidence |
| --- | --- |
| Hermetic UI/UX suite | `tests/test_production_ui_ux.py` |
| Transport / viewport / AI mode contracts | existing UI tests |
| Screenshots (320–1024) | `/opt/cursor/artifacts/ui-ux-screenshots/` + store `media/ui-ux/` |
| Usability matrix | `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/internal/production-ui-ux-matrix.md` |

## Unresolved production blockers (freeze)

- No merge to `main`  
- No NUC/physical install from this agent  
- No `PRODUCTION_*` secret fill  
- Deployment Center authorizes/acknowledges only — signed host install still required after freeze lift  
- Live Jira deep-links depend on enrolled integration endpoints  
