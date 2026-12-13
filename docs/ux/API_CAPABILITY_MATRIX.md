# JARVIS V2.38 — API ↔ UI Capability Matrix (Phase A)

**Source of truth:** `ui/index.html` + `ui/modules/ux-overhaul.js` `request()` / special fetches on tip `feature/jarvis-next-generation`.  
**Rule:** No fake production endpoints. Missing evidence → Unavailable / Undiscovered — never invented healthy.

Legend: **UI** = first-class page · **Partial** = used in Overview/Settings/More · **API-only** = registered on agent, little/no SPA · **Observe** = read-only.

| API | Methods | UI surface | Capability | Honesty / gates |
|-----|---------|------------|------------|-----------------|
| `/health` | GET | Overview, status strip | Agent reachability | ≠ infrastructure health |
| `/health/inventory` | GET | Public probe | Inventory allowlist | Public shell |
| `/ready` | GET | Overview, Deployment, Readiness | Version, stop, enroll counts | Via `fetchReadyMetrics` |
| `/incidents` | GET | Overview criticals, **Incident Center**, search | **UX-19 single model:** Grafana alert state `firing`/`resolved` + nested remediation/resolver fields (`alert_state` ≠ `remediation_state`) | Empty firing ≠ healthy alone; Grafana platform health is a **different** signal (Monitoring / reachability) — never merge into infra health |
| `/incident-center` | GET | **Incident Center** (locked concept) | Summary Aktívne / V riešení / Vyriešené dnes + enriched cards | Same AutoResolver rows; no parallel DB |
| `/grafana-incident-health` | GET | Incident Center health panel | Sync/webhook/inbox/auth/discrepancies | Unreachable Grafana ≠ healthy infra |
| `/incident-analytics` | GET | Incident Center analytics | Evidence-only MTTD/MTTR | Null when samples insufficient — never fabricated |
| `/homepage-incident-brief` | GET | Homepage banner + denný briefing | Evidence-bound SK copy | No invented overnight wins |
| `/incident-evidence-packs` | GET | JI-* / briefing / RCA shared read model | `ux19_ji_shared_v1` packs from AutoResolver rows (provenance + alert≠remediation) | **≠** V235 `/incident-evidence` (F145); no second incident DB |
| `/unified-infrastructure-context` | GET | JI-01 API (homepage/topology consumers) | Bernolákovo+Malachov context + provenance/freshness | Never invents devices; unsupported ≠ healthy |
| `/daily-briefing` | GET | JI-14 structured homepage briefing API | Overnight structured JSON + shared evidence packs | **≠** `/homepage-incident-brief` (UX-19); no PIC UI edits |
| `/hybrid-ai-optimization` | GET | JI-12 hybrid optimization | Single budget authority; cloud-down → deterministic | No dual-budget fork; no mutation authority |
| `/cascade-protection` | GET/POST | JI-15 cascade precheck (+JI-11/13) | Blast-radius + Emergency Stop + verify/diagnostic | Advisory only; HTTP 200 ≠ verified |
| `/wan-policy-brief` | GET | JI-06 Multi-WAN advisory | Existing `wan_policy_brief` | Never overwrites Multi-WAN V10 |
| `/device-operations` | GET | Overview, Approvals | Pending ops | |
| `/device-decision` | POST | Approvals | Approve/reject device op | Explicit mutation |
| `/approvals` | GET | Approvals | Inventory notes | |
| `/decision` | POST | Approvals | Note verdict | Explicit mutation |
| `/sessions` | GET | JARVIS | Chat session list | |
| `/history?session=` | GET | JARVIS | Transcript | |
| `/chat` | POST | JARVIS | Assistant turn | Product: real model path only |
| `/budget` | GET/POST | Overview, Budget | AI spend | |
| `/resolver` | GET/POST | Overview, Automations, Settings | Modes, Emergency Stop, AI mode | Stop is sacred |
| `/resolver-local-test` | POST | Settings / AI | Local model probe | Admin |
| `/hybrid-ai` | GET | Overview, JARVIS control | Hybrid selection mode | |
| `/policy` | GET/POST | Settings | chat_auto / incident_auto | |
| `/topology` | GET | Overview, Infrastructure, Topology | Graph nodes/edges | Empty object ≠ success story |
| `/topology-simulate` | POST | Topology | What-if | Read-only simulate |
| `/intelligent-discovery` | GET | Infrastructure | Live asset merge | Prefer over static catalog |
| `/wan-health` | GET | Overview, Network/Internet | WAN probes | No “Evidence loaded” for `{}`/`[]` |
| `/multiwan-intelligence` | GET | Network | Multi-WAN intelligence | Observe |
| `/capacity-predictions` | GET | Overview, Monitoring | Forecasts | Must honor enable gate |
| `/capacity` | GET | Legacy Settings/Internet | Legacy capacity | Split-brain vs predictions |
| `/smarthome-health` | GET | Smart Home | Integration health | Observe |
| `/fibaro-health` `/fibaro-twin` | GET | Smart Home | Fibaro | Observe |
| `/netatmo-heating` | GET | Smart Home | Heating | Observe |
| `/nas-health` | GET | Infra / NAS panels | Storage | Observe |
| `/zyxel-wifi` `/wifi-rf` | GET | Network / Wi-Fi | AP / RF | Observe |
| `/port-intelligence` | GET | Network | Port/FDB | Observe |
| `/connectivity-investigation` | GET | Diagnostics | Path pack | Observe |
| `/device-classification` | GET | Infra | Class hints | |
| `/certificate-health` | GET | Maint / RCA | Certs | |
| `/integrations` | GET/POST | Integrations | Credential profiles | Secrets not echoed |
| `/operator-config` | GET/POST | Settings / enrollment | Derive/save | Admin |
| `/knowledge` `/knowledge-review` | GET/POST | Knowledge | Learning loop | |
| `/ai-quality` `/ai-feedback` | GET/POST | AI Control | Quality loop | Admin |
| `/model-registry` | GET/POST | AI / Settings | Local models | Admin |
| `/personal-automation` | GET | Automation Builder | Profiles / maint snapshots | Mostly evidence UI |
| `/platform-reliability` | GET | Platform Health / Readiness | Reliability registry | |
| `/recovery-readiness` | GET | Recovery surfaces | DR metadata | |
| `/compliance` | GET | Settings dump | Drift | |
| `/digital-twin-brief` | GET | Briefing-adjacent | Twin brief | Optional |
| `/rca-review` | GET/POST | RCA | Verdicts | |
| `/auth/session` `/auth/login` `/auth/logout` `/auth/password` | GET/POST | Login gate | Browser session | No Unlock-token UX |

### Upgrade-registered but UI-sparse (examples)

`/continuous-inspection`, `/hidden-problems`, `/mikrotik-*`, `/offline-independence`, `/advanced-diagnostics`, `/infrastructure-simulation`, `/voice-interface`, `/metrics/workers`, cross-site / remote-agent routes — available as admin snapshots or More pages when enrolled; not homepage primary.

### UX-19 contract notes (Incident Center)

- **Authoritative list:** one `/incidents` (or sibling-extended equivalent) consumed by homepage criticals **and** Incident Center — same IDs.
- **Grafana alert state** (`firing` / `resolved`) is primary for “is this still an open alert?”
- **Remediation state** (resolver phase / AI action) is adjacent metadata — never a second namespace named Alerts/Cases/Problems.
- **Grafana health** (can we reach Grafana/Prometheus?) belongs with observability honesty — **≠** infrastructure health and **≠** “zero firing.”
- **Ingest path:** `grafana_incident_hooks` → inbox → `resolver_ingest` / `incident_worker` only (no `POST /intelligent-discovery` for alerts).
- **Webhook HTTP:** `POST /grafana-webhook` (Bearer `INFRAOPS_GRAFANA_WEBHOOK_TOKEN` ≥32, before CSRF/admin gate) → `accept_grafana_webhook` → inbox. External `infraops-webhook` contact-point preserved as alternate ingress to the same inbox. Never use admin/session tokens for Grafana.
- **Reconciliation:** read-only Grafana runtime pull enqueues inbox diffs; API outage preserves local cases and never assumes zero alerts.
- **Product implementation:** landed on this tip (visibility + reconcile + Incident Center UI matching locked concept). Concepts remain SYNTHETIC demos only.
- **JI-* share:** Intelligence Engine consumes `ux19_ji_shared_v1` packs (`GET /incident-evidence-packs`, Incident Center / daily briefing / explain consumers) — same AutoResolver evidence; never a parallel incident store.
- **UX-FIX-05:** Grafana status ≠ `ok` ⇒ `summary.counts_trusted=false`, active/in_resolution/resolved zeros become `null`, homepage banner tone never `healthy` from empty feed. `grafana_unavailable_means_healthy` always false.
- **UX-FIX-09 (contract):** `/topology` nodes are **device-id strings** (not site objects); site cards come from JI-01 `/unified-infrastructure-context` or enrollment — not invented from topology node ids. Gallery mock: `INFRAOPS_UI_MOCK_SCENARIO=grafana_unavailable` for degraded Grafana fixtures.

### Explicit non-goals for product UI

- No fabricated live telemetry on product routes.
- No second incident/alert object model in SPA.
- No NUC / `PRODUCTION_*` writes from this UX workstream.
- Staging `/v1/*` agent is **not** the JARVIS SPA contract.
