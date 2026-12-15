<!-- In-tree copy of Library Phase 0 pack. Lane B stacked draft on PR #19.
Exact image sha256:f98a2ed9 is V2.38-only — this tree must not rebuild or rebind it.
JI-01…15 façades are NOT complete. -->

# JARVIS V2.39 — Acceptance criteria (Phase 0)

**Functional** = original JI loop **runs** on the JI surface and is **proven by behavior tests** (see TEST_STRATEGY). Façade landing is **not** acceptance.

V2.38 software CI green, Exact tar identity, and GET cascade fail-closed are **prerequisites / non-regression**, not V2.39 DoD.

---

## Phase 0 (this pack)

- [x] Eight Library docs under `docs/v239/`  
- [x] Measured V2.38 baseline (LOC / CC / cycles / coverage) with SHA  
- [x] JI-01…15 classified; façades named  
- [ ] Operator approval to implement (unsigned)  
- [ ] PR #19 merged (or operator waiver naming the baseline SHA)  
- [ ] Git branch `feature/jarvis-v239-autonomous-intelligence` — **not created**

---

## Global V2.39 DoD (release)

A V2.39 PR is **software-complete** only if all of the following hold. It is **not** production GO.

1. **0 remaining advisory-only JI IDs** vs CAPABILITY_MATRIX target — each of JI-01…15 is **functional** or **explicitly `blocked`** with operator reason (none blocked by default).  
2. **No competing modules** (architecture debt suite green; no parallel JI files; one budget; one correlator owner).  
3. **`features_extended` honesty:** an ID is listed only if the panel/loop ran **or** is explicitly `unavailable` with `ran: false`.  
4. **GET `/cascade-protection` no-target fail-closed** still holds.  
5. **Cascade is consumed** before recovery *recommendation* (M15).  
6. **Learning write path exists** and does **not** change Mode / fencing / enrollment (M2/M3).  
7. **Verification invoked** on recovery; HTTP 200 ≠ verified (M13).  
8. **Generated-runtime** tests pass for every new embed.  
9. **Hermetic + required CI** green on the V2.39 tip. Coverage gate **not** lowered below 70%.  
10. **No V2.38 RC files modified** as the means of shipping V2.39 (new `upgrade-infraops-v239.py`).  
11. **No NUC / physical writes / freeze lift** claimed by software green.  
12. AI / recs / twin / WAN remain `execution_authorization: false` except through Resolver admission.

Production GO (NUC, 72h, live CF, RC-05) is **out of band** — same operator rules as V2.38.

---

## Per-phase acceptance

| Phase | Exit |
|-------|------|
| 0 | This pack + measured numbers |
| 1 | Conditional stamps; contract tests; embed checklist doc in-repo (future); debt bans unchanged; JI-03 lying copy gone or true |
| 2 | M1 + M14 functional; homepage shows unknown/unavailable honestly |
| 3 | M2 + M3 functional; secret-free; no perm expand |
| 4 | M4 + M11 + M13 functional |
| 5 | M5 + M7 + M8 + M10 functional; no ML claim |
| 6 | M6 + M9 + M12 + M15 functional; V10 untouched; cascade consumed |
| 7 | `runtime.py` split wave 1 with aliases + generated-runtime parity; TD-08 design landed or explicitly deferred **by operator**; tracker green |

---

## Per-milestone acceptance (M1–M15)

Priorities: P0 must land before software-complete; P1 in the same PR unless operator splits; P2 may `blocked` with reason.

| M | Pri | Accept when | Fail if |
|---|-----|-------------|---------|
| **M1** | P0 | GET context requires bernolakovo+malachov; provenance/freshness on devices; invent-refuse; homepage still honest | Invented devices or healthy-empty |
| **M2** | P0 | Verified recovery writes memory; retrieve on JI-02; secrets redacted | Snapshot-only panel |
| **M3** | P0 | `feedback_*` used; outcomes recorded; permissions frozen | Static flags / lying copy |
| **M4** | P0 | UI RCA read hits correlator façade + engine; cause fields present | Index/`feature` stamp only |
| **M5** | P1 | Evidence-gated forecasts on JI or homepage **labeled as capacity**, not fake JI-05 | ML language; invented rows |
| **M6** | P2 | WAN brief consumed; `overwrites_multiwan_v10: false` | Any V10 write |
| **M7** | P2 | Drift observe→advisory; property-level only | Full-config overwrite |
| **M8** | P2 | Hidden problems on JI with Grafana-down honesty | Fabricated anomalies |
| **M9** | P2 | Ranked recs, non-executing; Preventive not impersonating unless it is this | Recs call admission |
| **M10** | P1 | Blast-radius sim on JI; soft-degrade | Twin as verified state |
| **M11** | P2 | Planner runs when enrolled; Stop halts; GET does not advertise a null run as success | Stamp-only JI-11 |
| **M12** | P1 | Cloud-down deterministic; real transports or explicit unavailable; one budget | Dual budget; stub-as-prod |
| **M13** | P0 | Verify on recovery path; HTTP 200 insufficient | Client-omitted probes → verified |
| **M14** | P1 | Briefing nested truth rendered or omitted honestly | Stamp-as-ran |
| **M15** | P0 | Precheck required before recovery recommendation; GET no-target fail-closed | Recommend without precheck |

---

## Non-acceptance (explicit)

| Claim | Status |
|-------|--------|
| “JI-01…15 landed” from V2.38 façade notes | **Not** V2.39 accept |
| Tip CI 21/0/1 on PR #19 | V2.38 software only |
| Exact `f98a2ed9…` | V2.38 artifact |
| Label tests green | **Not** functional |
| Gallery CI | ≠ RC-05; ≠ JI DoD |
| 70% coverage | Necessary, not sufficient |
| `runtime.py` still 3820 at Phase 6 | Allowed (extract is Phase 7) |
| BUG-FR-057 unfixed | Allowed (P2 polish) unless operator promotes it |

---

## Sign-off slots

Software-complete requires slots **2, 3, 4, 8, 10, 12** recorded as role-complete on RELEASE_TRACKER (people filled by FIX-93). Slot **9** signs threat-model deltas. Slot **13** signs UI consumption. Slot **1** does not sign implementation.
