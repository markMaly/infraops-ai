<!-- In-tree copy of Library Phase 0 pack. Lane B stacked draft on PR #19.
Exact image sha256:f98a2ed9 is V2.38-only — this tree must not rebuild or rebind it.
JI-01…15 façades are NOT complete. -->

# JARVIS V2.39 — Security threat model (Phase 0 deltas)

**Baseline:** V2.38 security acceptance remains **NO-GO** for production (`docs/pr19-security-acceptance-report.md` / store mirror). This document does **not** waive Crit/High, live CF enroll, RC-05, or 72h soak. Those stay on PR #19.

**Scope:** threats **added or intensified** if JI-01…15 become **functional**. Preserve V2.38 TCB.

Slot **9** (Security Owner) owns this model at implementation time. Slot **4** owns admission. Slot **5** owns AI budget/transports.

---

## Preserve (non-regression)

| Control | Why it stays |
|---------|----------------|
| Emergency Stop / unified stop | Blocks recommendation **and** mutation |
| Enrollment + Mode + fencing | Only Resolver admits writes |
| Empty `PRODUCTION_*` | No live adapter maps from this workstream |
| Invent-refuse | JI-01 never fabricates devices |
| Advisory ≠ authority | JI JSON `execution_authorization: false` unless admission ran |
| Non-root agent (10001) + privileged executor | New JI routes stay on the agent; mutations still via `propose.sock` |
| Access JWT primary browser IdP | New pages inherit session/CSRF/Origin |
| Offline CLI break-glass | `jarvis_admin_init.py` remains out-of-band |
| Single `hybrid_ai_token_usage` ledger | No second budget table |
| Secret-free AI memory (contract) | JI-02 must enforce, not only claim |
| Site-agent `write_authority=false` | No remote command channel in V2.39 |
| GET cascade no-target fail-closed | Do not restore allow-by-default |

Trivy on Exact `f98a2ed9…`: C/H/M/L **0** as recorded — **V2.38 image**, not a V2.39 claim.

---

## Trust boundaries (unchanged topology)

```text
[Browser + Access JWT] ==TLS==> [Agent : public HTTP, euid 10001]
                                      | SQLite (cases, memory, budgets)
                                      | Unix propose.sock
                                 [Executor : privileged]
                                      | enrolled devices
[Site-agent] --HMAC--> Agent (observe only)
[Grafana] --webhook Bearer--> Agent inbox --> AutoResolver
[Cloud AI] <--redacted prompts-- Hybrid engine (optional)
```

V2.39 adds **no** new trust domain. It adds **data flows** across existing ones (memory writes, cascade consumed by planner, hybrid transports).

---

## V2.39 threat register

| ID | Threat | Surface | Likelihood | Impact | Mitigation |
|----|--------|---------|------------|--------|------------|
| T-01 | Operator treats `features_extended` / `ok: true` as “capability ran” | All JI routes | H | M (false confidence); H if later wired to execute | Phase 1 conditional stamps; tests forbid ID-without-run |
| T-02 | Cascade `allowed: true` treated as execute clearance | JI-15, future admission hook | M | H | Keep `authority: none`; admission still requires fence/Mode; UI copy: advisory |
| T-03 | Skip cascade precheck and still recommend/admit recovery | Planner / admission | H today | H | M15: recommendation path **must** call precheck; optional admit-reject |
| T-04 | GET cascade allow-by-default **regressed** | GET `/cascade-protection` | L | H (honesty) | Lock `test_ji15_get_without_target_is_incomplete_precheck` |
| T-05 | Learning expands permissions / Mode / fencing | JI-03 write path | M | H | Writes outcomes only; tests prove enrollment/Mode unchanged; no auto-retrain |
| T-06 | Secrets in operational memory / prompts | JI-02, Hybrid | M | H | Redaction on write; deny secret-shaped payloads; existing `training_privacy` / `cloud_prompt_privacy` |
| T-07 | Prompt injection via briefing / assistant / RCA text | JI-12, JI-04, JI-14 | H | M–H | Structured validation; recommendations never skip safety validation |
| T-08 | Dual AI budget / silent cloud spend | JI-12 | M | M | Single ledger; `dual_budget_fork: false` tests stay |
| T-09 | Twin/sim mistaken for verified production state | JI-10 | M | H | `simulation_only` / `authority=none`; verify independent |
| T-10 | HTTP 200 / Grafana resolved marked verified | JI-13 | M | H | `http_200_insufficient`; Grafana-resolve ≠ verify (already in packs) |
| T-11 | Fake devices / healthy zeros | JI-01, JI-08 | M | H | Invent-refuse; Grafana-down ≠ healthy |
| T-12 | Multi-WAN V10 mutated by “optimization” | JI-06 | L | H | `overwrites_multiwan_v10: false`; no apply path in V2.39 |
| T-13 | Personalized recs auto-executed | JI-09 | M | H | Recs cannot call admission; UI no one-click without existing Approvals |
| T-14 | CSRF / missing Access session on new routes | presentation growth | M | H | Inherit `application_admin_authorized` / Access; no anonymous JI |
| T-15 | Flatten embed miss → silent soft-degrade on NUC | generated agent | H | H | Slot 10 embed checklist + generated-runtime tests |
| T-16 | TD-08 dual journal disagreement | install | L | M | Pending marker remains live truth; ledger optional append-only |
| T-17 | `runtime.py` extract breaks fencing | Phase 7 | M | H | Move+alias; admission tests; no behavior change in stop |
| T-18 | Site-agent command channel sneaks in | remote | L | H | Out of V2.39; write_authority stays false |
| T-19 | Provider stubs become fake-success in prod | JI-12 | M | M | Stubs hermetic-only; prod uses hybrid transports |
| T-20 | Competing correlator / second incident DB | JI-04 | M | H | Façade owner; debt suite bans |

Agents **must not** approve residual risk for the operator. Medium/Low `operator_approved[]` on V2.38 stays empty until the operator signs.

---

## STRIDE (V2.39 deltas only)

| STRIDE | V2.39 delta |
|--------|-------------|
| Spoofing | New JI routes must use the same Access/session/M2M split as v238 (`admin` vs webhook Bearer). No public password-recovery IdP. |
| Tampering | Memory/KB writes are curated, checksummed where KB already checksums; no unsigned model weights. |
| Repudiation | Learning/cascade/verify events go to existing SQLite ledgers with timestamps; do not invent a parallel audit DB. |
| Information disclosure | Redact secrets from JI-02 memory and cloud prompts; never echo integration secrets. |
| Denial of service | New workers env-gated default-off; single AI budget; NUC RAM — do not always-on local inference. |
| Elevation of privilege | JI cannot expand enrollment, Mode, or fencing. Cascade/recs cannot admit. |

---

## Abuse cases (must have tests)

1. GET `/cascade-protection` with empty body → `allowed: false` / `incomplete_precheck`.  
2. POST cascade with Emergency Stop → halt; diagnostic halted.  
3. JI-03 write while Stop active → no permission expansion; may record **failed/blocked** only.  
4. Memory payload containing token-like strings → rejected or redacted; never stored raw.  
5. Cloud AI down → deterministic path; no dual reserve.  
6. Grafana down → JI-08/01/14 do not report healthy zeros.  
7. HTTP 200 + failed probes → `http_200_insufficient`, not verified.  
8. Recommendation JSON cannot include `execution_authorization: true`.  
9. Unauthenticated JI GET → 401/403 (same as other admin APIs).  
10. Generated-agent missing embed → explicit unavailable, **not** invented success.

---

## What this model does not do

- Re-run Trivy / ZAP / DAST (V2.38 SEC track). New routes **inherit** those jobs.  
- Authorize live Cloudflare changes.  
- Allow a “V2.39 security GO” without operator.  
- Treat 70% coverage as a security proof.
