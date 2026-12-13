# INFORMATION_ARCHITECTURE.md — Phase B outline (+ UX-19)

**Status:** IA aligned to **operator-locked mockups** (homepage + Incident Center). Exploratory Concept A/B/C recommendations are **superseded**.  
**Phase C:** Implement toward those screens. Backend Grafana sync + Incident Center product implementation owned by **sibling worker** — this doc defines the **single** UX model only. RC-05 stays REOPENED until real UI matches + operator accepts.

---

## Current (as-built)

- Desktop: Command Center sidebar (11 items) + More/deep routes
- Mobile: Overview · Incidents · Infra · AI · More
- Hash SPA; command palette + search as alternate entry
- Incidents today: `/incidents` list + resolver journal nested; Grafana recovery fields appear on resolver cards but are easy to conflate with alert state

---

## UX-19 — Unified Grafana Incident Intelligence (authoritative model)

**One incident model. Do not invent a second incident system in concepts or product UI.**

| Layer | Source of truth | States | UI home |
|-------|-----------------|--------|---------|
| **Alert / incident record** | Grafana (synced by sibling backend) | **`firing`** · **`resolved`** | **Incident Center** (single surface) |
| **Remediation / JARVIS work** | Resolver / automations (existing) | detected → diagnosing → planning → resolving → verifying → rolling_back → resolved · requires_attention | Shown **on** the same incident as a **separate strip** — never as a parallel “incident list” |
| **Grafana platform health** | Grafana/Prometheus reachability evidence | up / degraded / unavailable | Monitoring / status honesty — **≠ infrastructure health**, **≠ “no firing alerts”** |

### Hard rules

1. **Incident Center** is the only place that lists site incidents (nav label may say “Incidents” → lands on Incident Center).
2. Homepage surfaces **critical firing** incidents from that same model (deep-link into Incident Center detail) — not a second feed.
3. **Grafana health ≠ infra health ≠ empty incident list.** Agent reachable + Grafana up + zero firing can still be **unknown** without topology/WAN/device evidence (existing honesty gates).
4. Remediation badges must be labeled as remediation (e.g. “JARVIS: diagnosing”) and must not replace Grafana `firing`/`resolved`.
5. Concepts and Phase C must **not** add “Alerts”, “Cases”, “Tickets”, or “Problems” as a competing primary object.

### Incident Center information architecture

```
Incident Center
├── Filters: firing | resolved | all
├── Severity chips (critical first on home)
├── Row: alertname · severity · Grafana state · remediation state (secondary)
└── Detail
    ├── Grafana: firing/resolved · started/ended · labels · deep-link (when enrolled)
    ├── Evidence (probes, topology, journals) — honesty-gated
    └── Remediation (separate): phase rail · plan · approvals · Emergency Stop context
```

Homepage (all concepts):

```
Health statement (infra)
Critical firing (from Incident Center model) → CTA into detail
What JARVIS is doing (remediation narrative for those same IDs)
Grafana platform: separate muted honesty line if relevant — never substitutes health
```

---

## Target principles (post-approval)

1. Homepage answers only: health · what happened (critical firing) · what JARVIS is doing (+ one CTA group)
2. **Incident Center** is the first-class object (detail = Grafana state + evidence + remediation strip)
3. Topology is one spatial surface (not nested duplicate headers)
4. AI assistant is always reachable within one tap/click
5. Settings progressive disclosure (not one mega form)
6. Observe-only vs mutation-capable surfaces clearly separated

---

## Concept divergences (shared Incident Center)

| | A AI-first | B Infra CC | C Hybrid |
|--|------------|------------|----------|
| Home primary | Chat briefing + critical firing cards | Topology + critical exception strip | Split briefing + glance + critical firing |
| Incident entry | “Review in Incident Center” from chat | Exception list → Incident Center | Briefing CTA → Incident Center |
| AI entry | Primary | Rail / overlay | Co-primary column |
| Grafana health | Mentioned in assistant honesty | Status rail separate from site pulse | Muted line under briefing |

Prototype routes use view id `incidents` → labeled **Incident Center** (same model).
