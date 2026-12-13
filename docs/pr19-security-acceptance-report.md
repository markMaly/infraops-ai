# PR #19 — JARVIS public security acceptance (SEC-01…17)

**Status:** SEC-17 consolidator — **live Exact only** `sha256:f98a2ed9…` / agent `b838674e…`. Source/CI `209aa5c` · content pin `377bf65` · bind `9551a72`. **Superseded:** `9c57eb69` · `b9433d94` · `5347626e` · `0c319f78`. Tip CI **21 success / 0 fail / 1 skipped** (`extended` ≠ pass). **Tip CI ≠ Final GO.**  
**Timezone:** Europe/Bratislava · **Updated:** 2026-12-13 ~19:24 CET  
**Repo:** `markMaly/infraops-ai` · **Sole PR:** [#19](https://github.com/markMaly/infraops-ai/pull/19)  
**Branch:** `feature/jarvis-next-generation`  
**Audited evidence tip:** `b43f775ea03209812ea31adb57a0a0e935b9f4ae` (`b43f775`) · **Report tip:** see §1  
**Governance:** `docs/pr19-aud-r3-05-governance.md` (AUD-R3-05)  
**Constraints:** no new PR · no merge/deploy · no live Cloudflare/prod changes · **never put secrets/credentials in this report** · **agents must not approve residual risks for the operator** · **never waive Crit/High** · **password-recovery public surface superseded by CF Access JWT SSO** · **tip CI green ≠ production readiness / Final GO**

**Library mirror (consolidator store):** `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/docs/pr19-security-acceptance-report.md` (kept in sync with this in-tree file)  
**Round 4 consolidation skeleton:** `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/docs/pr19-aud-r4-consolidation.md`

### Canonical inputs

| Kind | Path |
|------|------|
| This report (in-tree) | `docs/pr19-security-acceptance-report.md` |
| AUD-R3-05 governance | `docs/pr19-aud-r3-05-governance.md` |
| CF Access SSO evidence (Library) | store `docs/pr19-cloudflare-access-sso.md` |
| Manual CF | `docs/jarvis-next-generation/CLOUDFLARE_ZERO_TRUST_MANUAL.md` |
| AUD-03 live enrollment | `docs/jarvis-next-generation/CLOUDFLARE_LIVE_ENROLLMENT.md` |
| SEC-15 register | `deploy/sec15-findings-register.json` |
| SEC-15 ML register (proposed ≠ operator-approved) | `deploy/sec15-medium-low-acceptances.json` |
| Release checksums | `deploy/release-checksums.json` |
| CycloneDX SBOM | `docs/sec-12-cyclonedx-sbom.json` |
| Access gate | `resolver/cloudflare_access.py` |
| Access SSO (primary IdP) | `resolver/access_sso.py` |
| HTTP hygiene | `resolver/http_security.py` |
| Staging image / compose | `staging/Dockerfile.agent`, `staging/docker-compose.yml` |
| Independent review (Library) | store `docs/pr19-independent-security-review.md` |
| AUD-R2-04 feed (Library) | store `internal/aud-r2-04-risk-governance-feed.md` |
| AUD-R2-05/06 feed (Library) | store `internal/aud-r2-05-06-feed.md` |
| AUD-R2-01 DAST feed (Library) | store `internal/aud-r2-01-dast-feed.md` |
| AUD-R2-02 Trivy feed (Library) | store `internal/aud-r2-02-trivy-feed.md` |
| AUD-R2-03 runtime feed (Library) | store `internal/aud-r2-03-runtime-feed.md` |
| Scanner pin manifest | `deploy/security-scanner-pins.json` |
| Production image digest bind | `docs/aud-r2-02-production-image-digest.json` |
| Exact artifact (AUD-R3-04 / DEP-02) | store `docs/pr19-aud-r3-04-exact-artifact.md` |
| Tip CI green note | store `internal/pr19-tip-ci-b43f775-green.md` |

### Evidence class legend (do not collapse)

| Class | Meaning |
|-------|---------|
| **Historical** | Prior Debian/OpenSSH image evidence (Crit/High OPEN). Superseded; retained for audit trail only. |
| **Current exact-image** | Live promote `sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca` @ bind `9551a72` (content pin `377bf65`; CI tip `209aa5c`). Trivy C/H/M/L **0** as recorded. **Not live:** `9c57eb69` · `b9433d94` · `5347626e` · `0c319f78`. |
| **Software acceptance** | Code/CI/software gates (F-01…03, Access SSO software, tip CI, local DAST). Necessary, **not** production authorization. |
| **Operator-only** | Live CF enroll, Medium/Low `operator_approved[]`, RC-05 human visual, merge/NUC/freeze lift. Agents cannot approve. |
| **Production authorization** | Sole authoritative SECURITY release verdict in the next section. Tip CI green **≠** production ready. |

---

## Authoritative release decision

> **This section is the only production SECURITY release verdict for PR #19.**  
> Subordinate “PASS software”, library clears, local DAST zeros, tip CI green, and historical notes are **not** production GO (AUD-R3-05).  
> **Tip CI green ≠ production readiness / Final GO.**

| Field | Value |
|-------|-------|
| **Authoritative decision** | **NO-GO** |
| Decision basis | Evidence matrix below (fail closed). Operator: RC-05 · live CF · 72h. Tip CI @ `209aa5c`: 21 success · 0 fail · 1 skipped. |
| Audited evidence tip | Bind `9551a72` / image `f98a2ed9…`. CI tip `209aa5c`. Historical `9c57eb69` · `b9433d94` · `5347626e` · `0c319f78` **superseded**. |
| Crit/High clear (exact-image Trivy) | **TRUE** — CRITICAL=**0** · HIGH=**0** on `sha256:f98a2ed9…` (`docs/aud-r2-02-production-image-digest.json` @ bind `9551a72`) |
| Historical Crit/High | **Superseded** — Crit=1 High=52 @ `sha256:c48d94df…` (OpenSSH era); High=47 @ `sha256:8155fd1e…` (Debian B+C) — **not** current |
| Crit/High waivers | **FORBIDDEN** (agents and operators) — clear is by fix + re-scan, not waiver |
| Operator Medium/Low acceptance | **PENDING** — `operator_approved[]` empty (CI `accepted[]` = proposed only) |
| Agents approving operator risk | **FORBIDDEN** |
| CF Access JWT SSO (primary browser IdP) | Software **PASS** @ `fa92c31` ⊂ tip; **live enroll Not verified** (P0 OPEN / operator-only) |
| Local password-recovery public surface | **Cancelled / superseded** — not a production path when Access SSO verified |
| Offline NUC CLI recovery | **Retained** (`scripts/jarvis_admin_init.py --force`) — out-of-band only |
| Tip CI @ `b43f775` | **21/21 SUCCESS** (software acceptance) — **does not** authorize production |
| AUD Round 4 (R4-01…09) | **CODE/DOCS LANDED** — R4-01…09 remeds on tip; tip CI after remeds pending; still ≠ Final GO (see consolidation) |
| Merge / NUC / freeze lift | **Not authorized** |
| Release checksum `--verify` @ tip | **FAIL** — stale pin `2838260`; mismatches `deploy/agent.env.example` + `upgrades/upgrade-infraops-v238.py` (rebind in flight by exact-artifact lane) |

### Evidence matrix (derived status — fail closed)

| Evidence | Result @ tip `b43f775` | Blocks production GO? |
|----------|------------------------|------------------------|
| Trivy digest `docs/aud-r2-02-production-image-digest.json` | Present · C/H/M/L=**0** recorded · live image `sha256:f98a2ed9…` (bind `9551a72`; pin `377bf65`). `0c319f78…` **superseded**. | **no (alone)** — clear necessary, not sufficient |
| Findings register Crit/High | Rows `AUD-R2-02-OS-CRIT-001`, `AUD-R2-02-OS-HIGH-001` status **fixed** (consistent with Trivy 0/0) | no (alone) |
| Register ↔ Trivy consistency | Both show Crit/High clear on exact image (consistent) | — |
| Register-alone Crit/High clear | **Insufficient / forbidden** (AUD-R3-05; gate enforces Trivy) | N/A (not claimed) |
| Historical Trivy Crit=1 High=52 @ `sha256:c48d94df…` | **Historical only** — superseded by Chainguard exact image | no (historical) |
| Software F-01 / F-02 / F-03 | **Closed** (necessary, not sufficient) | no (alone) |
| Access SSO JWT verify (sig/iss/aud/exp/nbf) | **PASS software** @ `fa92c31` ⊂ — every protected request | no (alone) |
| Access SSO enrollment map (never auto-admin) | **PASS software** — unknowns denied; empty map fail-closed | no (alone) |
| Access SSO secure logout | **PASS software** — app session revoke + Access logout URL | no (alone) |
| AUD-R3-07 Access SSO DAST companion | **PASS** hermetic 10/10 @ `bec7c06`/`fa92c31` ⊂ | no (alone) |
| AUD-R2-01 / primary authenticated DAST | Local Crit/High **0**; session suite 31/31 (Access-off) | no (alone) |
| Tip CI same-HEAD green | **21/21 SUCCESS** @ `b43f775` — **≠** production readiness | **YES** if treated as Final GO; alone **does not** authorize |
| AUD-R2-02 library (python-pkg) | Crit/High/Medium **0** | no (alone) |
| AUD-R2-03 runtime | Landed @ `1b6bd18` ⊂ — no Crit/High delta | no |
| Medium/Low `operator_approved[]` | **Empty** | **YES** (production residuals) |
| Live Cloudflare Access SSO Verified | **No** (Not verified) — primary browser IdP mandate | **YES** (P0 / operator-only) |
| RC-05 human visual | **REOPENED** / PENDING | **YES** (Final) |
| AUD-R4-01…09 remeds | **CODE/DOCS LANDED** on tip — tip CI after remeds still required; ≠ production GO | **YES** if treated as Final without CI+operator gates |
| Release checksum `--verify` | **FAIL** @ `6db4e18` — pin `2838260`; `agent.env.example` + `upgrade-infraops-v238.py` digest mismatch; rebind in flight | **YES** |
| Missing / stale / inconsistent evidence | Fail-closed; do not claim clear without machine-readable proof | fail-closed policy active |

**Why NO-GO (still):** Exact-image Trivy now shows C/H/M/L=0 on live `sha256:f98a2ed9…` @ bind `9551a72` (`0c319f78…` superseded) (Chainguard; not waived). That clears the historical OS Crit/High hold as **current exact-image evidence**, but **does not** authorize production. Remaining blockers: **live Cloudflare Access enrollment Not verified** (operator-only P0), **operator Medium/Low acceptance PENDING**, **RC-05 human visual REOPENED**, **`--verify` FAIL** (stale pin `2838260`) · **R4 remeds code-landed but tip CI after remeds + operator gates still open**, and policy that **tip CI green ≠ production readiness**. No Crit/High waiver path exists (clear is by remediation + re-scan only).

**This report does not authorize merge, NUC deploy, freeze lift, live Cloudflare/prod mutation, Crit/High waiver, or operator residual-risk acceptance. Tip CI ≠ ready for production.**

---

## Supporting status (not production GO)

| Item | Verdict | Class |
|------|---------|-------|
| Software F-01 / F-02 / F-03 (SEC-16) | **Closed** @ `93631fc` ⊂ (fail-closed Verified) | Software acceptance |
| AUD-R2-01 authenticated DAST (local) | Crit/High = 0 @ `7fb6a73` ⊂ | Software acceptance |
| AUD-R2-02 / R3-01 / R3-04 production image OS | **CLEARED (exact-image)** — C/H/M/L **0** on live `sha256:f98a2ed9…` @ `9551a72` (`0c319f78…` superseded) | Current exact-image |
| Historical OS Crit/High | Crit=1 High=52 @ `sha256:c48d94df…`; High=47 @ `sha256:8155fd1e…` | Historical (superseded) |
| AUD-R2-02 production image **library** (python-pkg) | Cleared — Crit/High/Medium **0** | Current exact-image |
| AUD-R2-03 generated-agent runtime | Landed @ `1b6bd18` ⊂ — 5/5 local OK; NUC **NOT_CLAIMED** | Software acceptance |
| Tip CI @ `b43f775` | **21/21 SUCCESS** — **≠** production authorization | Software acceptance |
| Browser IdP | **Cloudflare Access JWT SSO** primary @ `fa92c31` ⊂ (**PASS software**); live enroll **Not verified** | Software + operator-only |
| Local public password recovery | **Cancelled** — superseded by Access SSO | Software acceptance |
| Offline NUC CLI password recovery | **Retained** — audited break-glass only | Operator-only |
| Operator Crit/High residual acceptance | **N/A / FORBIDDEN** — must be fixed + re-scanned; never waived | — |
| Operator Medium/Low residual acceptance | **PENDING** — `operator_approved[]` empty | Operator-only |
| AUD Round 4 | **CODE/DOCS LANDED** — see consolidation skeleton; tip CI after remeds pending | Software remeds landed |
| Release checksum `--verify` | **FAIL** @ `6db4e18` — pin `2838260`; exact-artifact rebind in flight | Software / release integrity |
| Confidence | High that exact-image C/H/M/L are **0** on live `sha256:f98a2ed9…`; authoritative production decision remains **NO-GO** | Production authorization |

---

## 1. Exact audited SHA

| Field | Value |
|-------|-------|
| **Branch tip / report tip** | `26bd67c21a1474a6f1375cc436cf24f66ec869fd` (`26bd67c`) — AUD-R4-07 fold; R4-01…09 code/docs landed (image bind still `b43f775` ⊂) |
| **Audited image evidence** | Machine-readable `docs/aud-r2-02-production-image-digest.json` · tip_sha `758a7f7` ⊂ · push/bind tip `b43f775` |
| **SSO software tip** | `fa92c31` ⊂ — `resolver/access_sso.py` + admin/UI/v238 wiring; evidence store `docs/pr19-cloudflare-access-sso.md` |
| **Authoritative production image** | `sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca` · Crit **0** · High **0** · Medium **0** · Low **0** (recorded) · euid **10001**. Prior `0c319f78…` **superseded**. |
| **Not authoritative** | `sha256:50f2d8d5…` (SEC-15 claim Id not reproduced) · historical `sha256:c48d94df…` / `sha256:8155fd1e…` |
| Prior evidence tips | `8536112` High=47 Debian; `b63b1a9`/`f51080a` Crit=1 High=52; `0a6ba39` AUD-R2-05/06; `fa92c31` Access SSO |
| Software F-02 fail-closed tip | `93631fc` ⊂ — F-02 Verified (ancestor; **not** production GO) |
| F-02 fail-closed content | `e1e6428` · bind `947e0f0` |
| F-01 content | `dde15f7` |
| F-03 / bind default | `cfb7fb6` |

### 1b. Artifact digests (SHA-256 — tip HEAD for registers; historical controls retained where unchanged)

| Artifact | SHA-256 / note |
|----------|----------------|
| `docs/aud-r2-02-production-image-digest.json` | Live image `sha256:f98a2ed9…` · C/H/M/L=0 recorded @ bind `9551a72`. Historical file hash for `0c319f78…` era **superseded**. |
| `deploy/sec15-findings-register.json` | `6215e392804a68db1f07746c89e872d2d6a982168bfc41029b1d58269fdab6b0` — OS Crit/High rows **fixed** |
| `deploy/sec15-medium-low-acceptances.json` | `2679e45807b678ce2a4171f5d09b4ccb96fbd836f87c65e41ad729664507a63c` — `operator_approved=[]` |
| `deploy/security-scanner-pins.json` | See tip blob |
| `docs/sec-12-cyclonedx-sbom.json` | See tip blob (app SBOM; image SBOM is separate) |
| Image SBOM | `docs/aud-r2-02-production-image-sbom.json` · sha256 `5921a8675a11270532727a6deb1774ff9882ca4d819dbcb0677ead5a8f4d5cbb` |
| Other controls (`resolver/*`, staging, scanners) | Unchanged from prior consolidator table unless tip blob differs — recompute with `sha256sum` / `git rev-parse HEAD:path` at claim time |

Digests of this report are recorded in §1c after they land on tip.

### 1c. Image supersession lineage (exact-image authority)

| Image Id | Tip / bind | Crit | High | Status |
|----------|------------|------|------|--------|
| `sha256:f98a2ed9…` | bind `9551a72` / pin `377bf65` / CI `209aa5c` | **0** | **0** | **CURRENT live Exact** |
| `sha256:0c319f78…` | `b43f775` / scan `758a7f7` | **0** | **0** | **SUPERSEDED** (not live) |
| `sha256:50f2d8d5…` | SEC-15 claim | claimed 0 | claimed 0 | **Not authoritative** (Id not reproduced) |
| `sha256:8155fd1e…` | `8536112` | 0 | 47 | Historical / superseded |
| `sha256:c48d94df…` | `b63b1a9` / `f51080a` | 1 | 52 | Historical / superseded (OpenSSH present) |

---


### Release checksum verify (honest status @ tip)

| Field | Value |
|-------|-------|
| Command | `python3 scripts/release_artifacts.py --verify` |
| Tip audited | `6db4e1833a582075cd95b7e64934d40d580e45e7` (`6db4e18`) |
| Result | **FAIL** |
| Stale pin commit | `2838260ed12dc3a75663d3f99369c8a513f3d129` (`2838260`) |
| Errors | `digest_mismatch:deploy/agent.env.example` · `upgrade_digest_mismatch:upgrades/upgrade-infraops-v238.py` |
| Rebind owner | Exact production artifact lane (`bc-8a0889e5…`) — checksum rebind **in flight**; this consolidator does **not** rewrite pins |
| Production impact | **Blocks** software release integrity / Final GO until `--verify` **ok** on same HEAD |
| Authoritative decision | Remains **NO-GO** (Final stays NO-GO) |

> Historical note: tip CI **21/21 SUCCESS** was claimed at image-bind tip `b43f775` with `--verify` **ok** @ pin `2838260`. That claim does **not** transfer to HEAD `6db4e18` while verify is **FAIL**.

---

## 2. F-01 / F-02 / F-03 evidence

| ID | Was | Status | Evidence |
|----|-----|--------|----------|
| **IR-F01** | High | **Closed** | Unauth `GET /ready` probe-only (`probe:true`, `detail:auth_required`); no public `openai_secret_*` / stop / safety. Full posture behind `application_admin_authorized()`. Content `dde15f7`. `tests.test_sec_04_05_web_api` ReadyProbeAuthzTests OK. |
| **IR-F02** | High | **Closed (software Crit/High)** — fail-closed **Verified** | Production/release: `access_required()`; missing TEAM+AUD → `access_misconfigured()` → `origin_access_gate` deny (`cloudflare_access_misconfigured`); `JARVIS_CF_ACCESS_REQUIRED=0` ignored under prod. JWT when configured. Webhooks bypass JWT (Host+Bearer/HMAC). Default `JARVIS_HTTP_BIND=127.0.0.1`. Tests: `test_sec16_f02_access_failclosed` + `test_cloudflare_access_origin`. **Live CF Not verified.** |
| **IR-F03** | Med-High | **Closed** | Staging `USER 10001:10001` + `INFRAOPS_STAGING_BIND=127.0.0.1`; generated-runtime + deploy inject + `agent.env.example` loopback (`cfb7fb6`). `test_sec_1012_hardening` / `sec_1012_contracts` OK. |

### Medium residual (does **not** clear production NO-GO; **not** operator-approved)

- **Live Cloudflare Access JWT SSO Not verified** (`SEC15-ML-002` / CF Access SSO P0) — **primary browser IdP**; software JWT/enrollment/logout **PASS** @ `fa92c31` ⊂; live enroll **Not verified**; operator approval **PENDING**.
- **Public local password recovery cancelled** — no forgot/reset/SMTP/MFA-recovery-code surface when SSO verified; offline NUC CLI retained.
- **Staging CoreDNS omit NNP** — `dns1`/`dns2` only (`dns_hardening`: still `cap_drop: ALL` + `NET_BIND_SERVICE` + `read_only`); **agent retains** `no-new-privileges` — **not** F-03 reopen; residual **proposed**, not operator-approved.
- Manual checklist §10 / `CLOUDFLARE_ZERO_TRUST_MANUAL.md` + AUD-03 `CLOUDFLARE_LIVE_ENROLLMENT.md` (public interactive HOLD until production security acceptance) — complementary ops, never sole control.
- **AUD-R4 remeds OPEN** — do not treat tip CI or image Crit/High clear as Round 4 complete.

---

## 3. Threat model (SEC-01) — trust boundaries

### 3a. Supersession (2026-12-13)

| Prior path | Decision |
|------------|----------|
| Public/local password recovery (forgot/reset tokens, SMTP, MFA recovery codes, email verify) | **Cancelled** — not pursued on PR #19 |
| Primary browser identity | **Cloudflare Access JWT SSO** (Zero Trust IdP) |
| When Access SSO is verified (TEAM+AUD + live enroll) | Local password-recovery **public surface removed** — browser auth is Access JWT at the edge/origin; no public forgot/reset/SMTP lifecycle |
| Offline NUC CLI | **Kept** — `scripts/jarvis_admin_init.py --force --operator …` for break-glass on-box only (audited; not a public HTTP surface) |
| Authoritative release | Remains **NO-GO** (live SSO Not verified + RC-05 + R4 OPEN + operator ML + CI≠prod) — **no Crit/High waive**; exact-image Crit/High **cleared by scan**, not by waiver |

### 3b. Trust-boundary diagram

```
Browser / Grafana / remote-site
  → Cloudflare Tunnel + Access (primary browser IdP — JWT SSO)
      → Cf-Access-Jwt-Assertion (RS256 / JWKS; TEAM+AUD)
      → Agent HTTP (JARVIS_HTTP_BIND defaults 127.0.0.1)
          ├─ Production/release: Access TEAM+AUD mandatory (fail-closed if missing/misconfigured)
          ├─ Interactive browser: Access JWT is primary IdP; app session/CSRF/RBAC may layer after JWT
          ├─ Local public password recovery (forgot/reset/SMTP/MFA recovery codes): REMOVED when SSO verified
          ├─ /ready: public probe-only; full posture admin-gated
          ├─ Machine Bearer (opt-in recovery forbid by default) OR webhook Bearer/HMAC (not Access JWT)
          ├─ Grafana webhook: Bearer≠admin + Host + HMAC opt + allowlist
          │     recovery_authorized_by_webhook: false (always)
          └─ Privileged APIs → authorized recovery under RBAC / E-Stop / fencing

Offline NUC (break-glass; not public):
  → scripts/jarvis_admin_init.py --force --operator <id>
      → privileged_password_recovery (audited; rotates password + MFA; revokes sessions)
```

AI providers untrusted for authorization. Spoofable `X-Forwarded-*` / `CF-Connecting-IP` never grant auth. Access JWT validation never trusts those headers (`resolver/cloudflare_access.py`).

### 3c. IdP / recovery surface matrix

| Surface | Role | Status |
|---------|------|--------|
| Cloudflare Access JWT (`Cf-Access-Jwt-Assertion`) | **Primary browser IdP** | Software **PASS** @ `fa92c31` ⊂; live enroll **Not verified** (P0 OPEN) |
| JWKS / TEAM+AUD / outage | Fail closed when required | Prod/release cannot disable via `JARVIS_CF_ACCESS_REQUIRED=0` |
| Enrollment map (`JARVIS_CF_ACCESS_ROLE_MAP` / file) | Claims→RBAC; never auto-admin | **PASS software**; empty map fail-closed |
| App session + CSRF + RBAC (SSO bootstrap) | Post-IdP app layer | **PASS software** — password login `401 sso_required` when SSO primary |
| Secure logout | App session revoke + Access logout URL | **PASS software** |
| Public forgot / reset / SMTP / MFA recovery codes | Local password recovery | **Cancelled / removed when SSO verified** |
| HTTP `POST /auth/recovery` | Privileged admin recovery API | Admin-only; machine opt-in; **not** a public recovery IdP |
| Offline NUC CLI `jarvis_admin_init.py --force` | Break-glass | **Retained** |
| Webhook Bearer/HMAC | M2M | Never Access JWT; never authorizes recovery |

### 3d. Concrete Access SSO evidence @ `fa92c31` ⊂ tip

Canonical Library evidence: `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/docs/pr19-cloudflare-access-sso.md`.

| Control | In-tree evidence | Result |
|---------|------------------|--------|
| JWT verify (sig/iss/aud/exp/nbf) on protected requests | `resolver/cloudflare_access.py` + `resolver/access_sso.py`; `tests/test_access_sso.py` | **PASS software** |
| JWKS cache + unknown-kid refresh | Access JWT path | **PASS software** |
| Enrollment map → RBAC (`access` identity kind) | `resolver/access_sso.py`, `resolver/rbac.py`; never auto-admin; unknowns denied | **PASS software** |
| Spoofed identity / `X-Forwarded-*` / `CF-Connecting-IP` ignored | Spoof denylist + Access JWT required | **PASS software** |
| Password browser login disabled when SSO primary | `POST /auth/login` → `401 sso_required`; obsolete password sessions revoked | **PASS software** |
| Secure logout | `POST /auth/logout` revokes app session + returns Access logout URL | **PASS software** |
| Grafana webhook / machine Bearer separate from JWT | Webhook bypass JWT; admin Bearer without JWT denied under SSO | **PASS software** |
| AUD-R3-07 Access SSO DAST companion (hermetic) | 10/10 probes PASS (`access_jwt_*`, spoof, webhook, loopback health, sibling boot) | **PASS** |
| Primary authenticated DAST (Access off) | 31/31 including login enumeration + logout boundaries | **PASS** (local) |
| Live Cloudflare enrollment / MFA policy | Operator manual; no live CF this run | **Not verified** |

Public paths (DAST-stable): `GET /auth/session` (SSO bootstrap), `POST /auth/login` (lab only / `sso_required`), `POST /auth/logout` (session + Access logout URL), `POST /auth/password` (blocked under SSO primary). Public `/auth/recovery` forgot/reset **absent**.

---

## 4. Production configuration

| Control | Tip evidence | Operator |
|---------|--------------|----------|
| **`JARVIS_HTTP_BIND`** | Default **`127.0.0.1`** | Keep loopback; no WAN `0.0.0.0` |
| **Tunnel (docs)** | `CLOUDFLARE_ZERO_TRUST_MANUAL.md` → `http://127.0.0.1:8090` | Operator-only; not live-verified |
| **No public origin** | Loopback default + prod Access fail-closed | Confirm :8090 unreachable without tunnel |
| **Access SSO (primary IdP)** | `fa92c31` ⊂ — TEAM+AUD + valid JWT or deny; `JARVIS_CF_ACCESS_SSO` | Live enroll Access app + MFA; set `JARVIS_CF_ACCESS_ROLE_MAP` before cutover |
| **Enrollment map** | Never auto-admin; empty map fail-closed | Populate enrolled identities→roles; verify unknowns denied |
| **Secure logout** | App revoke + Access logout URL | Confirm live Access logout URL works |
| **Local public password recovery** | Superseded — do **not** expose forgot/reset/SMTP | Keep public recovery surface absent when SSO verified |
| **Offline NUC CLI** | `jarvis_admin_init.py --force --operator` | Break-glass only; audit operator id; rotate MFA |
| **Grafana webhook** | `POST /grafana-webhook` (+ alias) | Split hooks host; never admin token |
| **Authorized recovery** | Webhook never authorizes recovery | Freeze/shadow until recovery acceptance elsewhere |
| **Exact production image** | `sha256:f98a2ed9…` C/H/M/L 0 recorded | Promote only this Id; never treat tip CI alone as deploy GO |

---

## 5. SEC-01…17 rollup

| ID | Theme | Result |
|----|-------|--------|
| SEC-01 | Threat model | **PASS** — Access JWT SSO primary IdP; public password recovery cancelled; offline NUC CLI retained |
| SEC-02 | AuthN (Access JWT SSO primary; app session layered; lockout) | **PASS software** @ `fa92c31` ⊂ — login `sso_required` when SSO primary; no public forgot/reset/SMTP |
| SEC-03 | AuthZ RBAC | **PASS software** — enrollment map→role; `access` identity kind; unknowns denied |
| SEC-04 | Web ASVS (headers, logout CSRF) | **PASS software** — secure logout + Access logout URL |
| SEC-05 | API (rate, errors, staging Bearer, `/ready` probe) | **PASS software** |
| SEC-06 | CF Access JWT SSO / edge | **PASS software** @ `fa92c31` ⊂ — JWT/JWKS/enrollment/logout; **live enroll Not verified** (P0) |
| SEC-07 | Webhooks M2M | **PASS software** |
| SEC-08 | AI / agentic authz | **PASS software** |
| SEC-09 | Recovery / supervisor ACL | **PASS software** |
| SEC-10 | Secrets / rotation | **PASS software** |
| SEC-11 | Containers | **PASS software** — F-03 Closed; CoreDNS NNP residual Medium scoped |
| SEC-12 | Supply / SBOM / scanners | **PASS software** — tip CI fail-closed |
| SEC-13 | Security monitoring | **PASS** |
| SEC-14 | Mandatory E2E | **PASS** |
| SEC-15 | CI gates + register | Exact-image Crit/High **cleared** (Trivy 0/0 + register fixed); ML rows **proposed** only; register≠sole Crit/High clear (AUD-R3-05); tip CI ≠ prod GO |
| SEC-16 | Independent review | **PASS software** — F-02 fail-closed Verified; overall production still **NO-GO** |
| SEC-17 | Consolidated acceptance | **This document — authoritative decision NO-GO** (AUD-R3-05 + AUD-R4-07 sync) |

---

## 6. Remaining findings

### Exact-image Crit/High (CLEARED by scan — not waived)

| ID | Sev | Status | Note |
|----|-----|--------|------|
| AUD-R2-02-OS-CRIT-001 / `CVE-2026-60002` | **Critical** | **fixed** (exact-image) | OpenSSH removed via B+C Paramiko; Chainguard base; Trivy CRITICAL=**0** on `sha256:0c319f78…` — **never reopen via OpenSSH fallback**; **never waive** |
| AUD-R2-02-OS-HIGH-001 | **High** | **fixed** (exact-image) | Historical High=52 / High=47 superseded; Trivy HIGH=**0** on `sha256:0c319f78…` — **never waive** |

### Medium/Low (proposed only — production needs operator approval)

| ID | Sev | Status | Note |
|----|-----|--------|------|
| Live CF Access SSO enroll / attest | **Medium→P0** | Residual / **proposed** | Software JWT/enrollment/logout **PASS**; **live** enroll / MFA policy still **Not verified** |
| Staging CoreDNS omit NNP | **Medium (scoped)** | Residual / **proposed** | dns1/dns2 only; agent retains NNP; contracts PASS |
| SEC15-ML-002 | Medium | **Proposed (CI register)** | No live CF in CI — **not** operator-approved |
| IR-F04 webhook neg. HTTP | Medium | Partial / **proposed** | Follow-on coverage |
| Tip CI scanners | Medium | Tip CI **21/21 SUCCESS** @ `b43f775` — still ≠ production GO | Fail-closed; do not equate to Final |
| Host forge / `__Host-` / baseline `source/app.py` | Low–Med | Residual / **proposed** | Access + never deploy baseline bare |
| Prod Compose root UID | Low–Med | Residual / **proposed** | Staging non-root Closed; R3-02 forces 10001 on candidate |
| SEC15-ML-001 / ML-003 | Low | **Proposed (CI register)** | Audit≠HSM; RBAC residual — **not** operator-approved |
| AUD-R4-01…09 | Mixed | **CODE/DOCS LANDED** | All R4 lanes code/docs on tip — consolidation skeleton; tip CI ≠ Final GO |

Software F-01/F-02/F-03 Crit/High remain **Closed**. Medium/Low above are **proposed** only until operator signs §6a `operator_approved[]`.

---

## 6a. Risk acceptance governance (AUD-R2-04 + AUD-R3-05)

**Hard rules**

1. **Agents must not approve residual risks for the operator.** Agent/CI text may only **propose**.
2. **Proposed ≠ operator-approved.** CI register rows in `deploy/sec15-medium-low-acceptances.json` (`acceptance_class=proposed_ci_register`) satisfy the **software/CI** Medium/Low recording gate only.
3. **Operator-approved** Medium/Low acceptance requires **all** of: rationale, ownership (`owner`), expiration (`expires_at`), operator identity, `approved_at` — recorded under `operator_approved[]` (currently **empty**) and mirrored here.
4. **Never waive Critical or High.** Crit/High must be **fixed and re-evidenced** (Trivy digest CRITICAL=0 and HIGH=0, consistent register). Crit/High must **never** appear in the Medium/Low register; agents and operators must **never** place Crit/High in `operator_approved[]`.
5. **Crit/High clear is evidence-derived.** Manually marking the findings register `resolved`/`fixed`/`closed` without matching Trivy evidence is **invalid** and fail-closed (`scripts/sec15_security_gates.py`).
6. **Tip CI green ≠ production readiness.** Same-HEAD green is software acceptance only.

### Crit/High remediation path (CLOSED on exact image — no waiver)

| Field | AUD-R2-02-OS-CRIT-001 (`CVE-2026-60002`) | AUD-R2-02-OS-HIGH-001 |
|-------|------------------------------------------|------------------------|
| Severity | **Critical** | **High** |
| Status | **fixed** on exact image `sha256:0c319f78…` | **fixed** on exact image `sha256:0c319f78…` |
| Evidence | Trivy digest CRITICAL=**0** @ `b43f775` | Trivy digest HIGH=**0** @ `b43f775` |
| Historical | Crit=1 @ `sha256:c48d94df…` (OpenSSH required) | High=52 → High=47 (Debian) → **0** (Chainguard) |
| Remediation landed | B+C Paramiko transport; OpenSSH removed; Chainguard MANAGED base | Chainguard base clears Debian High inventory |
| Waiver / residual acceptance | **FORBIDDEN** (clear is by fix+rescan) | **FORBIDDEN** |
| Agent approval | **FORBIDDEN** | **FORBIDDEN** |

Authoritative decision remains **NO-GO** until remaining production gates pass (operator Medium/Low, live CF, RC-05, Round 4 remeds as applicable). Exact-image Crit/High clear is **necessary, not sufficient**. There is **no** Crit/High residual-acceptance shortcut.

### Proposed Medium/Low residual acceptances (agents / CI — not operator)

| ID | Sev | Proposed by | Proposed at | Rationale (summary) | Operator status |
|----|-----|-------------|-------------|---------------------|-----------------|
| SEC15-ML-001 | Low | `sec-13-15-e2e-ci` | 2026-12-13 | Tamper-evident hash chain ≠ HSM; HSM/WORM = operator enrollment | **PENDING** |
| SEC15-ML-002 | Medium | `sec-13-15-e2e-ci` | 2026-12-13 | Live CF not mutated by CI; app-layer fail-closed proven | **PENDING** |
| SEC15-ML-003 | Low | `sec-13-15-e2e-ci` | 2026-12-13 | admin/viewer/machine RBAC sufficient for RC | **PENDING** |
| CoreDNS omit NNP | Medium (scoped) | consolidator | 2026-12-13 | dns1/dns2 only; agent retains NNP | **PENDING** |
| Live CF enroll | Medium | consolidator | 2026-12-13 | Forbidden for agents; docs HOLD until operator | **PENDING** |

### Operator-approved residual acceptances

| ID | Sev | Owner | Expires | Operator identity | Approved at | Rationale |
|----|-----|-------|---------|-------------------|-------------|-----------|
| — | — | — | — | — | — | **None yet** — awaiting explicit operator approval |
---

## 6b. AUD-R2-06 — Scanner / supply pinning (AUD-R2-05/06 feed)

Canonical pin manifest: `deploy/security-scanner-pins.json`.  
Evidence: Library `docs/pr19-aud-r2-05-06-continuous-repro.md` · feed `internal/aud-r2-05-06-feed.md`.  
**Policy:** `auto_merge_dependency_updates=false` · `auto_deploy_on_scan=false` · mutable `:stable`/`:latest`/`:weekly` forbidden in release validation.  
**Daily continuous scan:** `.github/workflows/continuous-security-scan.yml` (cron `17 5 * * *` UTC) — PR gates remain in `m610-security.yml`.

| Pin | Value | Source | Tip CI / DB timestamp |
|-----|-------|--------|------------------------|
| Gitleaks action | `gitleaks/gitleaks-action@ff98106e4c7b2bc287b24eaf42907196329070c7` (v2.3.9) | pins + workflow | Recorded in job logs; artifact timestamps after tip CI |
| Semgrep image | `semgrep/semgrep:1.110.0@sha256:a147965cd455dd773f639b09c53b1428aa2d24f1c3459ca203a8ce84845e8f18` | pins + workflow | Version file + `semgrep-scan-*-at.txt` artifacts |
| Trivy action | `aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25` (v0.36.0) | pins + workflow | Binary pin `version: v0.77.0` |
| Trivy binary | `v0.77.0` | pins + workflow | `trivy-version.json` + `VulnerabilityDB` in scan JSON (tip CI) |
| pip-audit / cyclonedx-bom | `2.10.1` / `9.0.2` | pins + workflow | `audit-tools.txt` + `scan-repro-metadata.json` |
| ZAP image | `ghcr.io/zaproxy/zaproxy:2.16.1@sha256:7840969c7c9fead565bf9734b12f49f6886db90b1d35b1f74d79710bbd081dab` | pins + workflow | **Replaces** mutable `:stable`; `zap-image-pin.txt` + start/finish timestamps |
| Staging agent base | See tip `staging/Dockerfile.agent` (Chainguard path may supersede prior slim pin) | tip Dockerfile | Built image Id → staging artifacts |
| curl helper | `curlimages/curl:8.10.1@sha256:d9b4541e214bcd85196d6e92e2753ac6d0ea699f0af5741f8c6cccbfcf00ef4b` | pins + workflow + compose | Digest pin |
| Staging compose images | prometheus / grafana / coredns / wiremock / nginx / node-exporter / python — all `@sha256:…` | `staging/docker-compose.yml` + pins | Release-validation digest pins |
| checkout / setup-python / upload-artifact / upload-sarif | SHA-pinned actions | pins + workflows | n/a |
| CycloneDX SBOM | `docs/sec-12-cyclonedx-sbom.json` · digest in §1b/§1c | in-tree | tip blob |
| Lockfile | `requirements-integrations.lock.txt` | in-tree | tip blob |

**Vuln DB + scan timestamps:** emitted per run into `security-evidence/` / `zap-out/` (`scan-started-at`, `scan-finished-at`, `trivy-repro.json` / `trivy-version.json` with `VulnerabilityDB`, ZAP pin file). First tip CI after pin commit populates live DB updated-at — do not invent pre-run values.

---

## 7. Scanners / consolidator evidence

| Control | Result |
|---------|--------|
| `tests.test_sec16_f02_access_failclosed` | **OK** (12) |
| `tests.test_cloudflare_access_origin` | **OK** (9) |
| `tests.test_access_sso` | Landed @ `fa92c31` ⊂ — JWT/enrollment/spoof/outage/UI contracts (Library SSO evidence **PASS**) |
| `tests.test_sec_04_05_web_api` | **OK** |
| `tests.test_sec_1012_hardening` | **OK** |
| `scripts/sec_1012_contracts.py` | **PASS** |
| SEC-15 register | Crit/High rows **fixed** — **not** sole Crit/High authority (AUD-R3-05) |
| SEC-15 Trivy evidence | Digest CRITICAL=**0** HIGH=**0** on `sha256:0c319f78…` @ `b43f775` |
| SEC-15 ML register | Proposed CI rows only; `operator_approved=[]` |
| Tip CI @ `b43f775` | **21/21 SUCCESS** — software acceptance only; **≠** production GO |
| Source-security `openai_key` | **Cleared** — hermetic DAST fixture is `ci-fixture` (no `sk-` shape) |
| Semgrep / Gitleaks / Trivy / ZAP | Jobs in `.github/workflows/m610-security.yml`; tip outcomes fail-closed; pins §6b |
| AUD-R2-01 / primary authenticated DAST | Local Crit/High **0**; Access-off session suite **31/31** |
| AUD-R3-07 Access SSO DAST companion | Hermetic **10/10 PASS** (`bec7c06`/`fa92c31` ⊂) — JWT accept/deny, spoof, webhook, health |
| AUD-R2-02 / R3-04 production image Trivy | Live Exact `sha256:f98a2ed9…` — C/H/M/L **0** recorded. `0c319f78…` **superseded**. |
| AUD-R2-03 generated-agent runtime | Landed @ `1b6bd18` ⊂ — 5/5 local; SYNTHETIC/SIMULATED; NUC NOT_CLAIMED |
| Live CF Access SSO enroll / pen-test | **Not executed** / **Not verified** |
| Release checksum `--verify` | **FAIL** @ `6db4e18`/`42fc99b` — stale pin `2838260`; `digest_mismatch:deploy/agent.env.example` + `upgrade_digest_mismatch:upgrades/upgrade-infraops-v238.py`; rebind in flight by `bc-8a0889e5…` |
| `sec15_security_gates.authoritative_release_decision` | Always **NO-GO** from this evaluator; `release_authorized=false` |
| AUD-R4-01 + AUD-R4-09 | Code **landed** @ `08437ee` (fail-closed Crit/High evidence + mandatory suite skip gate) — owned by FIX-56; consolidator folds status only |

---

## 8. SBOM

| Item | Path / status |
|------|---------------|
| CycloneDX (app) | `docs/sec-12-cyclonedx-sbom.json` |
| CycloneDX (production image) | `docs/aud-r2-02-production-image-sbom.json` · sha256 `5921a867…` · 45 components |
| Lockfile | `requirements-integrations.lock.txt` pinned |
| npm | N/A |

---

## 9. Independent verification (SEC-16)

| Field | Value |
|-------|-------|
| Authoritative production decision | **NO-GO** (AUD-R3-05; matches §Authoritative release decision) |
| F-01 / F-02 / F-03 | **Closed** (F-02 fail-closed Verified) — not production GO |
| AUD-R2-01 DAST | Local Crit/High **0** |
| AUD-R2-02 / R3-04 exact-image OS | **CLEARED** — C/H/M/L **0** on live `sha256:f98a2ed9…` (`0c319f78…` superseded) |
| Historical OS Crit | Superseded — was OPEN openssh CVE @ `sha256:c48d94df…` |
| AUD-R2-02 library | **Cleared** (python-pkg C/H/M = 0) |
| AUD-R2-03 runtime | Landed — no Crit/High impact |
| Access SSO software (JWT/enrollment/logout) | **PASS** @ `fa92c31` ⊂ — store `docs/pr19-cloudflare-access-sso.md` |
| Live CF Access SSO | Explicitly **Not verified** (primary IdP mandate) |
| Public password recovery | **Cancelled / superseded** by Access SSO |
| Offline NUC CLI | **Retained** |
| Tip CI | **21/21 SUCCESS** @ `b43f775` — **≠** production authorization |
| Release checksum `--verify` | **FAIL** @ `6db4e18` (pin `2838260`) — **≠** ready; rebind in flight |
| Operator Medium/Low acceptance | **PENDING**; Crit/High never waived |
| AUD Round 4 | **CODE/DOCS LANDED** — consolidation skeleton; tip CI after remeds pending |
| Library report | store `docs/pr19-independent-security-review.md` |

---

## 10. Manual Cloudflare checklist (docs only)

Source: `docs/jarvis-next-generation/CLOUDFLARE_ZERO_TRUST_MANUAL.md`

- [ ] Tunnel → loopback only (`JARVIS_HTTP_BIND=127.0.0.1`)
- [ ] Confirm :8090 **not** WAN-reachable without tunnel
- [ ] Access app as **primary browser IdP** + MFA; set `JARVIS_CF_ACCESS_TEAM` + `JARVIS_CF_ACCESS_AUD`
- [ ] Set `JARVIS_CF_ACCESS_ROLE_MAP` / enrollment file; confirm unknowns denied (never auto-admin)
- [ ] Verify Access JWT / JWKS / logout / Access-outage **fail-closed** (**live** — software already PASS @ `fa92c31` ⊂)
- [ ] Confirm secure logout hits Access logout URL in live enroll
- [ ] Confirm local public password-recovery surface **absent** once SSO verified (no forgot/reset/SMTP)
- [ ] Offline NUC CLI break-glass documented (`jarvis_admin_init.py --force --operator`)
- [ ] Split webhook hostname; Bearer≠admin; optional HMAC
- [ ] WAF/rate limits; firewall deny direct :8090; `JARVIS_COOKIE_SECURE=1`
- [ ] Audit retention; rotate offline — **never paste secrets**
- [ ] Operator signs Medium/Low residual acceptances (§6a) with rationale / owner / expiration

---

## 11. Remaining gates before production GO

- [x] Software F-01/F-02/F-03 Crit/High Closed documented on #19
- [x] Authoritative decision locked to evidence matrix → **NO-GO** @ tip `b43f775` (AUD-R3-05 + AUD-R4-07)
- [x] Crit/High waiver path removed (agents + operators)
- [x] Medium/Low proposed vs operator-approved separation retained; agents cannot approve
- [x] Crit/High clear requires Trivy digest evidence (not register alone) — gate + docs
- [x] AUD-R2-06 scanner/image digest pins + continuous daily scan landed (§6b)
- [x] AUD-R2-01 authenticated DAST landed — local Crit/High **0** noted
- [x] AUD-R2-03 runtime integration noted @ `1b6bd18` ⊂ (no Crit/High impact)
- [x] Exact-image Trivy C/H/M/L=0 on live `sha256:f98a2ed9…` @ bind `9551a72` (recorded; not waived). `0c319f78…` superseded.
- [x] Findings register reconciled to matching Trivy clear (fixed + digest 0/0)
- [x] Threat model supersession: CF Access JWT SSO primary IdP; public password recovery cancelled; offline NUC CLI retained
- [x] Access SSO software @ `fa92c31` ⊂ — JWT verify, enrollment map, secure logout, AUD-R3-07 10/10 (live enroll still **Not verified**)
- [x] Tip CI **21/21 SUCCESS** @ `b43f775` recorded as **software acceptance only** (≠ production GO)
- [ ] Live CF Access SSO verified (enrollment/MFA/logout/outage) — P0 / operator-only
- [ ] §10 CF checklist with operator evidence
- [ ] Operator-approved rows in §6a / `operator_approved[]`
- [ ] RC-05 human visual accepted
- [x] AUD-R4-01 + AUD-R4-09 code landed @ `08437ee` (fold status; tip CI after remeds still ≠ Final GO)
- [x] AUD-R4-02 exact-image integrity code landed @ `d9d7cbb`
- [x] AUD-R4-03 SSH hermetic test-mode isolation landed @ `b949694`
- [x] AUD-R4-08 prod-equivalent accept code landed @ `900e1b2`
- [x] AUD-R4-04…06 Access JWKS/MFA/RBAC code landed @ `bdeff4f`
- [ ] Release checksum `--verify` **ok** on same post-R4 HEAD (currently **FAIL** @ pin `2838260`; rebind in flight)
- [ ] Tip CI green re-claimed on post-R4 HEAD after verify ok (still ≠ Final GO)
- [ ] Separate Final merge / NUC deploy GO by operator

---

## 12. Iteration log (Europe/Bratislava)

| When | Change |
|------|--------|
| 2026-12-13 13:35–14:55 | Iterative consolidator folds → software F-01/F-02/F-03 Closed @ `93631fc` (historical; **not** current production GO) |
| 2026-12-13 ~14:55–15:17 | Tip re-attests through `3a25e27` (CoreDNS NNP Medium scoped) |
| 2026-12-13 ~15:25 | **AUD-05:** commit this report (+ SBOM) onto PR #19; Library mirror synced |
| 2026-12-13 ~15:30 | Tip → `431b01c` (AUD-03 enrollment docs); GitHub retrieval verified |
| 2026-12-13 ~14:30 CET | Tip → `06d51cb` (AUD-04 capacity embed); Access/bind/staging digests unchanged |
| 2026-12-13 ~14:28 CET | Tip → `552bed1` (checksum/manifest digest rebind only) |
| 2026-12-13 ~14:29 CET | Evidence tip → actual HEAD `8e9f3c8` (AUD-04 docs + checksum) |
| 2026-12-13 ~14:36 CET | **AUD-R2-04:** proposed vs operator-approved; agents cannot approve; Crit/High never waived |
| 2026-12-13 ~14:45 CET | **AUD-R2-05/06:** daily continuous scan; scanner/image digest pins; ZAP `:stable` removed |
| 2026-12-13 ~14:50 CET | Consolidator confirm: in-repo §6b matches `internal/aud-r2-05-06-feed.md`; evidence tip → `0a6ba39` |
| 2026-12-13 ~14:43 CET | Tip → `7fb6a73` (**AUD-R2-01** authenticated DAST); local DAST Crit/High **0** |
| 2026-12-13 ~14:45 CET | AUD-R2-02: openssh **required**; no Debian fix → Crit/High clear **NO-GO** (**historical**) |
| 2026-12-13 ~14:46 CET | Tip → `1b6bd18` (**AUD-R2-03** runtime); no Crit/High delta; **NO-GO** unchanged |
| 2026-12-13 ~15:10 CET | Tip CI `sec15-security-gates`: keep OPEN on `unresolved_crit_high` (CVE-2026-60002) (**historical**) |
| 2026-12-13 ~15:13 CET | Tip → `e92507a`: AUD-R2-02 **library** Trivy cleared; OS Crit **OPEN** — **not waived** (**historical**) |
| 2026-12-13 ~15:35 CET | **AUD-R3-05:** single authoritative **NO-GO**; remove contradictory SECURITY GO wording; Crit/High never waive; Medium/Low need operator approval; release status from Trivy+evidence (fail closed); gate no longer register-alone |
| 2026-12-13 ~15:55 CET | **SSO supersession:** password recovery cancelled; CF Access JWT SSO = primary browser IdP; local public recovery removed when SSO verified; offline NUC CLI retained; authoritative **NO-GO** kept; tip evidence HIGH=52 (**historical**) |
| 2026-12-13 ~16:00 CET | Tip → `fa92c31`: fold concrete Access SSO JWT/enrollment/logout + AUD-R3-07 10/10 evidence into SEC acceptance; **live enroll Not verified**; authoritative **NO-GO** kept |
| 2026-12-13 ~17:25 CET | **AUD-R4-07:** sync consolidator + in-repo mirror to Chainguard exact-image evidence Crit **0** High **0** on `sha256:0c319f78…` @ `b43f775`; tip CI 21/21 = software acceptance only; distinguish historical vs current vs operator-only vs production authorization; authoritative **NO-GO** kept; publish R4 consolidation skeleton |
| 2026-12-13 ~17:35 CET | Tip advanced: fold R4-01+09 (`08437ee`), R4-02 (`d9d7cbb`), R4-03 (`b949694`) as **code landed**; refresh digest file sha256 after R4-02 integrity fields; report tip `505b550`; R4-08 (`900e1b2`) also code landed; R4-04…06 still OPEN; tip `f3256c3`; production **NO-GO** unchanged |

---

## 1d. Report / governance / register digests (at tip)

| Artifact | SHA-256 |
|----------|---------|
| `docs/pr19-security-acceptance-report.md` | See tip blob (`git rev-parse HEAD:docs/pr19-security-acceptance-report.md` / `sha256sum`) after commit |
| `docs/pr19-aud-r3-05-governance.md` | See tip blob |
| `docs/aud-r2-02-production-image-digest.json` | `f9565e5f423c0e251b7e6b89b9b19470bf37a9a915e2d2300bc25440a02cc694` |
| `deploy/sec15-findings-register.json` | `6215e392804a68db1f07746c89e872d2d6a982168bfc41029b1d58269fdab6b0` |
| `deploy/sec15-medium-low-acceptances.json` | `2679e45807b678ce2a4171f5d09b4ccb96fbd836f87c65e41ad729664507a63c` |
| 2026-12-13 ~17:40 CET | Fold R4-04…06 (`bdeff4f`) — all R4-01…09 code/docs on tip `26bd67c`; digest still Crit 0 High 0 on `sha256:0c319f78…`; production **NO-GO**; tip CI after remeds pending |
| 2026-12-13 ~17:45 CET | **AUD-R4-07 honesty:** tip `6db4e18` `--verify` **FAIL** (stale pin `2838260`; `agent.env.example` + `upgrade-infraops-v238.py`); exact-artifact lane rebinding; Final / authoritative **NO-GO** kept |
