# VISUAL_ACCEPTANCE.md — RC-05 visual direction

**RC-05 status: REOPENED** until the **real product UI** matches the operator lock **and** the operator accepts.  
Playwright green / gallery AUTH-G fix (`80db3af`+) / GHA `ui-acceptance-gallery` **≠** visual acceptance (**harness ≠ human visual pass**).

Operator glance pack (store screenshots + interactive preview — **not** a PASS): [RC05_OPERATOR_ACCEPTANCE.md](./RC05_OPERATOR_ACCEPTANCE.md).

## Operator lock (authoritative)

Operator: **"takto dako to ma vyzerat."**

These Project-store mockups **supersede** any Concept A / B / C recommendation (including prior “recommend C”):

| Screen | Reference |
|--------|-----------|
| Homepage | `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/media/ux-direction/homepage-concept.png` |
| Incident Center | `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/media/ux-direction/incident-center-concept.png` |

### Locked product shape (from mockups)

- **Hybrid AI + infra**, mobile-first, dark charcoal
- Brand: **JARVIS · Personal Intelligence Center**
- Slovak UI (Domov / Infra / JARVIS / Opravy / Viac)
- Homepage: greeting · green health banner · Bernolákovo/Malachov cards · JARVIS Intelligence (denný briefing + preventívne odporúčanie) · tile grid · Ask JARVIS bar
- **Incident Center** (Opravy): Aktívne / V riešení / Vyriešené dnes · Grafana-sourced cards · JARVIS analysis/progress **separate** from monitoring-only · recently resolved with verified recovery
- **DEMO / ilustračné dáta** labeled on concepts; product paths: **no fake success**
- **UX-19:** one incident model (`firing`/`resolved`); remediation strip separate; Grafana health ≠ infra health

### Phase B interactive preview (aligned to lock)

| Path | Role |
|------|------|
| [`concepts/locked/index.html`](./concepts/locked/index.html) | **Canonical** prototype matching mockups |
| [`concepts/index.html`](./concepts/index.html) | Launcher |
| `concepts/_archive/` | Superseded exploratory A/B (do not revive) |
| `concepts/c-hybrid/` | Redirect → locked |

**Stop** exploring alternate visual identities that conflict with the mockups.

---

## Phase gate

| Gate | State |
|------|-------|
| Phase A inventories | Delivered in `docs/ux/` |
| Phase B concepts | **Locked to mockups** (canonical `concepts/locked/`) |
| Operator visual-direction lock | **YES** (mockups) |
| Phase C full product implementation | **In progress toward lock** — Incident Center SK/mobile nav (Domov/Opravy) + summary cards on tip; still honesty-gated; no fake APIs/success; RC-05 not closed |
| RC-05 closed | **NO** — needs real UI match + operator accept |
| RC-05 operator pack published | **YES** (evidence only) — [RC05_OPERATOR_ACCEPTANCE.md](./RC05_OPERATOR_ACCEPTANCE.md) |
| Gallery AUTH-G | Fixed on tip `80db3af`+ (sibling) — does not close RC-05 |

---

## Explicit non-goals until product match

- No merge to `main`, no NUC, no `PRODUCTION_*` writes from this workstream
- No fabricated live telemetry on product routes
- No second incident model
