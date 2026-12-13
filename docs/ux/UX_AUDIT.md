# JARVIS V2.38 — UX Audit (Phase A)

**Status:** Phase A complete · Phase C–E blocked on operator visual-direction approval  
**Tip audited:** `feature/jarvis-next-generation` @ `80db3af` (updated on each UX push)  
**Product path audited:** generated V2.38 SPA from `ui/index.html` + `ui/modules/ux-overhaul.{js,css}` (embed via `scripts/build_ui.py` → upgrade chain)  
**Data honesty:** Product paths must not fabricate live telemetry. Gallery/mock evidence is **SIMULATED**. Concept prototypes in `docs/ux/concepts/` use **SYNTHETIC** fixtures only.

> **RC-05 visual acceptance is REOPENED.** Playwright green and screenshot galleries ≠ operator visual acceptance. Operator explicitly rejected the current visual design.

---

## 1. Screenshot inventory

| Gallery | Location | What it shows | Acceptance value |
|---------|----------|---------------|------------------|
| Hermetic UAT after-fix | Project store `media/pr19-ui-ux/pr19/after/` | Desktop/mobile chrome, alerts, chat, search | Interaction fixes proven; **not** visual-identity approval |
| RC-05 generated gallery | Project store `media/pr19-rc05-generated-gallery/` | Tip vs main across viewports | Tip often collapsed to login-gate (auth harness debt — sibling UI worker); **not** visual acceptance |
| RC-05 operator glance (latest) | Store `media/pic-rc05-human-review/` + `media/pic-aud-rc-generated-gallery/generated-app-interactive-preview.html` | Generated-app PIC home / Incident Center + 30-shot preview | **Published for operator accept** — harness ≠ PASS; index [`RC05_OPERATOR_ACCEPTANCE.md`](./RC05_OPERATOR_ACCEPTANCE.md) |
| Concept prototypes | In-repo `docs/ux/concepts/{a,b,c}/` | Interactive original-identity concepts | **Phase B** direction candidates |

Named product routes expected in galleries: `home`, `infrastructure`, `incidents`, `jarvis`, `topology`, `monitoring`, `smarthome`, `network`, `deployment`, `settings`, `more`, `login-gate`, `offline`, `degraded-health`, command palette / search / more drawer.

---

## 2. Route inventory (hash SPA)

### Primary chrome (Command Center / mobile)

| Hash | Label | Renderer (overhaul) | Notes |
|------|-------|---------------------|-------|
| `#home` | Overview | `homePage` | Five-question briefing + metric grid |
| `#incidents` | **Incident Center** (nav may say Incidents) | `resolverIncidents` (+ detail drawers) | **UX-19:** single Grafana-backed model (`firing`/`resolved`); remediation phase is a **separate** strip — do not invent a second incident list |
| `#infrastructure` | Infrastructure / Infra | `infrastructurePage` | Device catalog merge + topology panel |
| `#topology` | Topology | `topologyCommandPage` | Canvas, zoom, search |
| `#jarvis` | AI Assistant / AI | `chat` / control tabs | Sessions + `/chat` |
| `#automations` | Automatic Recovery | overhaul automations | Emergency Stop entry |
| `#monitoring` | Monitoring | `monitoringCommandPage` | Capacity predictions honesty |
| `#smarthome` | Smart Home | `smarthomeCommandPage` | Observe-only integrations |
| `#network` | Network | `networkCommandPage` | WAN / multiwan surfaces |
| `#deployment` | Deployment | `deploymentPage` | Agent / readiness glance |
| `#settings` | Settings | settings sections map | Large multi-section surface |
| `#more` | More (mobile) | `morePage` | Secondary destinations |

### Secondary / deep routes (More, palette, aliases)

`approvals`, `knowledge`, `budget`, `internet`, `dns`, `ai`, `integrations`, `diagnostics`, `packetpath`, `dnsresolve`, `simulation`, `replay`, `opmemory`, `offline`, `watchdog`, `recpackage`, `automation`, `profiles`, `maintprep`, `plathealth`, `readiness`.

Aliases: `dashboard`/`overview`→`home`, `chat`→`jarvis`, `operations`→`approvals`, `automation`↔automations.

### Shell chrome (non-hash)

Login gate (`#login-gate` DOM), command palette (⌘K), global search, alerts drawer, sidebar collapse, bottom nav (≤900px), offline public shell (`/offline.html`), PWA SW.

---

## 3. Component inventory (design-system primitives in overhaul)

| Component | Symbol / class | Role |
|-----------|----------------|------|
| Status badge | `statusBadge` / `.ds-status` | healthy · degraded · critical · unknown · unavailable |
| Metric card | `metricCard` / `.ds-metric-card` | Overview widgets (interaction + navigation) |
| Brief card | `.brief-card` | Five operational questions |
| Page header | `pageHeader` / `.page-head` | Title + refresh |
| Empty / error / skeleton | `emptyState` `errorState` `skeletonBlock` | Honesty states |
| Drawer / modal | `openDrawer` `openModal` | Incident detail, confirms |
| Data table | `dataTable` | Dense lists |
| Device card | `.device-card` | Infrastructure grid |
| Phase rail | `phaseRail` / `.phase-rail` | Incident lifecycle |
| Topology canvas | `renderTopologyCanvas` | Graph + zoom |
| Nav rebuild | `rebuildNavigation` | Sidebar + mobile + More |
| Search enhance | `enhanceSearch` | Fuzzy catalog + incidents |

Legacy core still present in `ui/index.html` (pre-overhaul helpers); overhaul reassigns `navigate`, `wireChrome`, palette, search.

---

## 4. UX issue register (operator + product)

| ID | Severity | Issue | Evidence |
|----|----------|-------|----------|
| **VIS-01** | **P0 (RC-05)** | Current visual identity rejected by operator — dashboard-like density, generic dark Command Center look | Operator direction; RC-05 reopened |
| **UX-19** | **P0** | Unified Grafana Incident Intelligence — need one authoritative **Incident Center**; Grafana `firing`/`resolved` vs remediation states must stay separate; homepage critical firing; **Grafana health ≠ infra health** | Sibling owns backend sync + product Incident Center; PIC owns concepts/IA (this workstream) |
| **VIS-02** | P0 | Homepage still reads as metric dump after briefing (widget grid competes with the five questions) | `homePage` structure |
| **VIS-03** | P1 | Dual visual systems: legacy tokens + overhaul `.ds-*` + accent themes (teal/sky/amber/rose/violet) without a coherent brand story | `ux-overhaul.css` + `:root` themes |
| **NAV-01** | P1 | Dual `navigate` bind on `[data-page]` (click flicker / wasted fetch) | Prior R8 audit |
| **NAV-02** | P1 | `navQuery` race on rapid navigation | Prior R8 audit |
| **NAV-03** | P2 | Collapsed sidebar uses first-letter truncation; no icons | UX-10 |
| **HON-01** | P1 (mitigated in tip) | Healthy without infra evidence — fixed BUG-FR-053 path; keep regression-watched | `homePage` infraHealth |
| **HON-02** | P1 (mitigated) | WAN “Evidence loaded” invention — fixed BUG-FR-054 | metric WAN branch |
| **HON-03** | P1 (mitigated) | Catalog remediation eligible without enroll — BUG-FR-055 | `DEVICE_CATALOG` |
| **AUTH-G** | P1 (sibling) | RC-05 gallery login collapse / false green — harness owned by UI sibling | Gallery QA review |
| **COMP-01** | P2 | Topology nests Infrastructure content (double headers) | UAT residual |
| **COMP-02** | P2 | Settings is a long multi-section form surface | `SETTINGS_SECTIONS` |
| **A11Y-01** | P2 | Status color alone; need stronger text + icon pairing in redesign | Status chips |
| **MOB-01** | P2 (mostly fixed) | Mobile search / menu scrim — prior UAT fixes; protect in redesign | after-fix gallery |

---

## 5. Feature capability matrix (summary)

See full API ↔ UI map in [`API_CAPABILITY_MATRIX.md`](./API_CAPABILITY_MATRIX.md).

| Area | UI surface | Backend | Honesty notes |
|------|------------|---------|---------------|
| Health briefing | Overview | `/health` `/incidents` `/topology` `/wan-health` `/ready` `/resolver` `/hybrid-ai` `/capacity-predictions` | Agent ≠ infra health |
| Incidents | **Incident Center** + drawers | `/incidents` (Grafana-synced; sibling extends) | Alert state `firing`/`resolved`; remediation phases separate; no second model |
| AI chat | JARVIS | `/sessions` `/history` `/chat` | No invented replies in product |
| Topology | Topology / Infra | `/topology` `/intelligent-discovery` `/topology-simulate` | Empty ≠ discovered |
| Automations | Automatic Recovery | `/resolver` `/device-operations` | Emergency Stop sacred |
| Smart home | Smart Home | `/smarthome-health` `/fibaro-*` etc. | Observe-first |
| Network / WAN | Network / Internet | `/wan-health` `/multiwan-intelligence` | Probes or unavailable |
| Approvals | Approvals | `/approvals` `/device-operations` `/decision` | Mutations explicit |
| Auth | Login gate | `/auth/session` `/auth/login` `/auth/logout` | Session cookie; no Unlock-token UX |
| Readiness | Deployment / readiness | `/ready` `/platform-reliability` | Not deploy-to-NUC from UI |

---

## 6. Frontend technical debt (summary)

See [`TECHNICAL_DEBT_REGISTER.md`](./TECHNICAL_DEBT_REGISTER.md). Headlines: monolithic `index.html`, dual navigate, build_ui sync risk, dead NAV_GROUPS sections, gallery auth harness (sibling), visual identity debt (this workstream).

---

## 7. Phase gate

| Phase | Deliverable | State |
|-------|-------------|-------|
| **A** | Inventories + this audit | **Done (this doc set)** |
| **B** | Benchmark + concepts aligned to operator lock | **Done — mockups supersede A/B/C picks** |
| **C–E** | Full product implementation toward locked mockups | **Unlocked for alignment**; RC-05 still REOPENED until real UI matches + operator accepts |

**Authoritative direction:** Project store `media/ux-direction/homepage-concept.png` + `incident-center-concept.png` (not Concept A/B/C). Canonical preview: `docs/ux/concepts/locked/`.
