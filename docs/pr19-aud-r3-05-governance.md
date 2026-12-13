# AUD-R3-05 — Security governance consistency (PR #19)

**Timezone:** Europe/Bratislava · **Updated:** 2026-12-13 ~15:35 CET  
**Repo:** `markMaly/infraops-ai` · **Sole PR:** [#19](https://github.com/markMaly/infraops-ai/pull/19)  
**Branch:** `feature/jarvis-next-generation`  
**Audited evidence baseline:** `6227ae08216a950d95a41168816382e67209dde4` (`6227ae0`) · tip carries this fold  
**Constraints:** no new PR · no Crit/High waiver · agents never approve operator risks · production remains **NO-GO** until evidence supports otherwise

**Canonical acceptance report (in-tree):** `docs/pr19-security-acceptance-report.md`  
**Library mirror:** `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/docs/pr19-security-acceptance-report.md`  
**Library copy of this doc:** `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/docs/pr19-aud-r3-05-governance.md`

---

## 1. One authoritative release decision

| Rule | Requirement |
|------|-------------|
| Single verdict | Exactly **one** authoritative production release decision exists: **GO** or **NO-GO**. |
| Owner document | `docs/pr19-security-acceptance-report.md` § **Authoritative release decision** is the only place that may declare production SECURITY release status. |
| Subordinate labels | Software closures (F-01/F-02/F-03), library Trivy clears, local DAST Crit/High=0, SEC rollup **PASS software**, and historical iteration notes are **not** production GO. |
| Forbidden phrasing | Do not write “SECURITY GO”, “GO holds”, or “This document — SECURITY GO” anywhere while overall Crit/High clear is false. |
| CI evaluator | `scripts/sec15_security_gates.py` always emits `authoritative_release_decision: "NO-GO"` and `release_authorized: false`. CI PASS ≠ production GO. |

**Current authoritative decision:** **NO-GO** (OS CRITICAL `CVE-2026-60002` + 61 OS HIGH open on production image Trivy evidence; baseline `6227ae0` ⊂ tip).

---

## 2. Crit / High — never waive

| Rule | Requirement |
|------|-------------|
| No waivers | Critical and High findings **must be fixed and re-evidenced**. No agent waiver. No operator residual-risk waiver for Crit/High. |
| Registers | Crit/High must **never** appear in `deploy/sec15-medium-low-acceptances.json` (`accepted[]` or `operator_approved[]`). |
| Findings register | `deploy/sec15-findings-register.json` may record OPEN Crit/High for visibility; marking `resolved`/`fixed`/`closed` alone does **not** clear production. |
| Scanner evidence required | Crit/High clear requires production-image Trivy digest evidence at `docs/aud-r2-02-production-image-digest.json` with `severity_counts.CRITICAL == 0` **and** `HIGH == 0`, consistent with the findings register. |
| Fail closed | Missing digest, empty/invalid `severity_counts`, register↔Trivy inconsistency, or Crit/High > 0 → **not clear** → production **NO-GO**. |

---

## 3. Medium / Low — operator approval only

| Rule | Requirement |
|------|-------------|
| Proposed ≠ approved | CI rows under `accepted[]` with `acceptance_class=proposed_ci_register` are **proposals** for the isolated software gate only. |
| Production acceptance | Medium/Low production residual acceptance requires **every** field: `id`, `severity`, `rationale`, `owner`, `expires_at`, `operator_identity`, `approved_at` under `operator_approved[]`. |
| Agents | **Agents must never** populate `operator_approved[]`, never sign as operator, never declare Medium/Low “accepted for production.” |
| Pending | Empty `operator_approved[]` → Medium/Low production acceptance **PENDING** → contributes to overall production **NO-GO** (does not override Crit/High rules). |

---

## 4. Generate release status from evidence (fail closed)

Production release status is **derived**, not narrated. All of the following must be true for Crit/High clear; otherwise fail closed to **NO-GO**:

| Evidence | Source | Clear only if |
|----------|--------|----------------|
| Production image OS+pkg Trivy | `docs/aud-r2-02-production-image-digest.json` | CRITICAL=0 and HIGH=0; file present; counts parseable |
| Findings register consistency | `deploy/sec15-findings-register.json` | No open Crit/High **and** agrees with Trivy (no register-only clear) |
| Software F-01/F-02/F-03 | tests + tip history | Closed — necessary, **not sufficient** for production GO |
| Authenticated DAST | AUD-R2-01 evidence | Local Crit/High 0 noted; tip CI green claimed only with artifact proof |
| Medium/Low production | `operator_approved[]` | Non-empty only after real operator signatures; else PENDING |
| Live CF / NUC / merge | operator-only | Never agent-claimed |

**Stale / inconsistent / missing → NO-GO:**

- Missing required evidence file  
- Register says Crit/High closed while Trivy CRITICAL/HIGH > 0  
- Trivy clear while register still lists open Crit/High  
- Digest bind / image Id not reconcilable with claimed remediation tip  
- Agent-authored “GO” text that contradicts evidence matrix  

Gate implementation: `scripts/sec15_security_gates.py` (`_trivy_crit_high_evidence`, `_register_vs_trivy_consistency`).

---

## 5. Decision algorithm (normative)

```
IF Trivy digest missing OR invalid OR CRITICAL>0 OR HIGH>0:
    authoritative_release_decision = NO-GO
ELSE IF findings register has open Crit/High OR disagrees with Trivy:
    authoritative_release_decision = NO-GO
ELSE IF operator_approved Medium/Low incomplete for known residuals:
    authoritative_release_decision = NO-GO   # Crit/High may be clear; production still NO-GO
ELSE IF tip CI / RC-05 / live CF / operator freeze-lift incomplete:
    authoritative_release_decision = NO-GO
ELSE:
    authoritative_release_decision = GO      # only when all evidence supports it
```

Agents may **propose** remediation paths. Agents may **not** flip the decision to GO without the evidence matrix above. Agents may **never** waive Crit/High.

---

## 6. Remediation path for current HOLD (not acceptance)

| Finding | Evidence | Path to clear (fix only) |
|---------|----------|---------------------------|
| `CVE-2026-60002` CRITICAL openssh-client | Trivy digest @ image `sha256:2b8cfa8c…` | Debian security rebuild **or** operator-authorized SSH-stack migration off OpenSSH client, then rebuild + rebind digest + re-scan showing CRITICAL=0/HIGH=0 |
| 61 OS HIGH | same digest | apt FixedVersion rebuild where available + Debian for remainder; re-scan |

Until Trivy evidence shows Crit/High clear, production remains **NO-GO**. No waiver path.

---

## 7. Sync obligations

| Artifact | Obligation |
|----------|------------|
| In-tree acceptance report | Must match Library mirror after every consolidator fold |
| This governance doc | In-tree + Library mirror kept in sync |
| SEC-17 rollup | Must restate authoritative **NO-GO** or **GO** identically to §Authoritative release decision — never a second verdict |
