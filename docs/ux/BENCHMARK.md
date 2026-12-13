# JARVIS V2.38 — Competitive & Pattern Benchmark (Phase B)

**Purpose:** Extract **interaction and information patterns** (not pixels, logos, or proprietary assets) to inform original JARVIS identity concepts.  
**Non-goals:** Do not copy UniFi/HA/Linear/ChatGPT/etc. visual systems. Concepts in `docs/ux/concepts/` are original.

---

## 1. Pattern library (cross-product)

| Pattern | Who exemplifies it | What to steal (idea only) | JARVIS fit |
|---------|--------------------|---------------------------|------------|
| **Health at a glance without a metric wall** | UniFi, Apple Home, Domotz | One dominant status + exception list | Homepage hero answers “healthy?” first |
| **Spatial / topology primacy** | UniFi, Auvik, Domotz | Map/topology as orientation, not a buried page | Concept B; Hybrid glance map |
| **Room / area mental model** | Apple Home, Home Assistant | Group by place & role, not by vendor API | Smart Home + site zones later |
| **Conversational operator** | ChatGPT, Dynatrace Davis, PagerDuty AIOps | Natural-language entry; AI narrates state & next step | Concept A; Hybrid briefing column |
| **Causal AI narrative** | Dynatrace Davis, PagerDuty AIOps | “What happened → why → what we’re doing” | Incident Center detail + Overview “what JARVIS is doing” |
| **Issue-centric workflow** | Linear, PagerDuty | Clean hierarchy, keyboard, progressive detail | **One** Incident Center (Grafana firing/resolved); remediation is a strip, not a second queue |
| **Alert state ≠ work state** | PagerDuty, Grafana Alerting | Firing/resolved vs acknowledge/remediate | UX-19: never conflate Grafana state with JARVIS remediation phase |
| **Observability up ≠ site up** | Grafana/Datadog status | Platform reachability separate from customer impact | Grafana health ≠ infra health on homepage |
| **Observability progressive disclosure** | Datadog, Grafana, Netdata | Dense power tools behind calm defaults | Monitoring secondary; don’t dump charts on home |
| **Live pulse / honesty of freshness** | Netdata, Grafana | Freshness & gaps visible | Unavailable ≠ green |
| **Automation with safety rails** | Home Assistant, PagerDuty | Explicit modes; confirm destructive paths | Emergency Stop + auto modes |
| **Minimal chrome, strong brand mark** | Linear, Apple HIG | Brand readable in first viewport; spare controls | All concepts; avoid dashboard chrome soup |

---

## 2. Product notes (patterns only)

### UniFi
- Network as a **place you look at**, not a table you audit first.
- Status language is simple (online / attention) with drill-down.
- **JARVIS takeaway:** Topology silhouette or site pulse belongs near the first answer to health.

### Apple Home / HIG
- Clarity, deference, depth; **one primary action** per view.
- Accessibility and Dynamic Type mindset; status never color-only.
- **JARVIS takeaway:** Homepage budget: brand, one health statement, one “what happened”, one “what JARVIS is doing”, one CTA group.

### Home Assistant
- Extreme customizability; powerful but easy to overwhelm newcomers.
- Entity honesty (unavailable states are first-class).
- **JARVIS takeaway:** Personalization later (Phase D); default must feel curated, not YAML-shaped.

### Linear
- Issue-centric, keyboard-first, calm density, excellent empty states.
- **JARVIS takeaway:** Incidents should feel like issues with phases, not alert spam cards.

### ChatGPT
- Conversation as the product; side context is secondary.
- Streaming confidence and clear user/assistant roles.
- **JARVIS takeaway:** Concept A — AI is the home; infra is a tool the assistant opens.

### Dynatrace Davis / PagerDuty AIOps
- AI explains **root cause and blast radius**; human approves high-impact acts.
- Noise reduction via correlation.
- **JARVIS takeaway:** Incident detail must narrate phase + evidence; Approvals stay explicit.

### Datadog / Grafana / Netdata
- World-class for power users; **wrong as a homepage** for a personal infrastructure guardian.
- Netdata’s strength: immediate live signal with clear offline/gap.
- **JARVIS takeaway:** Keep deep telemetry in Monitoring; home stays narrative + exceptions.

### Auvik / Domotz
- MSP-style topology + alerting for sites.
- **JARVIS takeaway:** Visual command-center concept (B) leans here — but JARVIS is personal, not ticket-queue MSP chrome.

---

## 3. Anti-patterns observed in current V2.38 UI

| Anti-pattern | Benchmark contrast |
|--------------|-------------------|
| Metric-card grid competing with briefing | UniFi/Home: one status story |
| Generic dark “ops dashboard” look | Linear/Apple: distinctive brand plane |
| Accent rainbow without identity lock | HIG: constrained palette |
| Nested topology / double headers | UniFi: one spatial surface |
| Gallery green ≠ operator delight | All premium products: human visual QA gates automation |

---

## 4. Concept mapping

| Concept | Primary benchmark anchors | Risk if over-copied |
|---------|---------------------------|---------------------|
| **A — Personal AI-first** | ChatGPT + Davis narrative + Home clarity | Becomes a chatbot with no infra spatial sense |
| **B — Infrastructure-first visual CC** | UniFi + Auvik/Domotz + Netdata pulse | Becomes MSP dashboard; AI feels bolted on |
| **C — Hybrid (recommended)** | Home/HIG clarity + Davis narrative + UniFi glance map + Linear issue craft | Overstuffed if both columns shout |

---

## 5. Direction lock (supersedes A/B/C recommendation)

Operator locked the visual target to Project-store mockups (`media/ux-direction/`). Those screens **supersede** any Concept A/B/C recommendation (including a prior “prefer C”). Pattern study above still informs Phase C craft; pixels/IA follow the mockups. See [`VISUAL_ACCEPTANCE.md`](./VISUAL_ACCEPTANCE.md).
