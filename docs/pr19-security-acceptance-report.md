# PR #19 — JARVIS public security acceptance (SEC-01…17)

**Status:** SEC-17 consolidator acceptance — **committed on PR #19 tip for audit retrieval**  
**Timezone:** Europe/Bratislava · **Updated:** 2026-12-13 ~16:00 CET  
**Repo:** `markMaly/infraops-ai` · **Sole PR:** [#19](https://github.com/markMaly/infraops-ai/pull/19)  
**Branch:** `feature/jarvis-next-generation`  
**Audited evidence baseline:** `6227ae08216a950d95a41168816382e67209dde4` (`6227ae0`) · **Report tip:** see §1  
**Governance:** `docs/pr19-aud-r3-05-governance.md` (AUD-R3-05)  
**Constraints:** no new PR · no merge/deploy · no live Cloudflare/prod changes · **never put secrets/credentials in this report** · **agents must not approve residual risks for the operator** · **never waive Crit/High** · **password-recovery public surface superseded by CF Access JWT SSO**

**Library mirror (consolidator store):** `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/docs/pr19-security-acceptance-report.md` (kept in sync with this in-tree file)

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

---

## Authoritative release decision

> **This section is the only production SECURITY release verdict for PR #19.**  
> Subordinate “PASS software”, library clears, local DAST zeros, and historical notes are **not** production GO (AUD-R3-05).

| Field | Value |
|-------|-------|
| **Authoritative decision** | **NO-GO** |
| Decision basis | Evidence matrix below (fail closed) |
| Audited evidence baseline | `6227ae0` (⊂ tip) |
| Crit/High clear | **FALSE** — Trivy CRITICAL=1 (`CVE-2026-60002`) + HIGH=52 @ tip digest |
| Crit/High waivers | **FORBIDDEN** (agents and operators) |
| Operator Medium/Low acceptance | **PENDING** — `operator_approved[]` empty |
| Agents approving operator risk | **FORBIDDEN** |
| CF Access JWT SSO (primary browser IdP) | Software **PASS** @ `fa92c31` (JWT/JWKS/enrollment/logout); **live enroll Not verified** (P0 OPEN) |
| Local password-recovery public surface | **Cancelled / superseded** — not a production path when Access SSO verified |
| Offline NUC CLI recovery | **Retained** (`scripts/jarvis_admin_init.py --force`) — out-of-band only |
| Merge / NUC / freeze lift | **Not authorized** |

### Evidence matrix (derived status — fail closed)

| Evidence | Result @ tip `fa92c31` (baseline `6227ae0` ⊂) | Blocks production GO? |
|----------|--------------------|------------------------|
| Trivy digest `docs/aud-r2-02-production-image-digest.json` | Present · CRITICAL=**1** · HIGH=**52** · image `sha256:c48d94df…` (bind tip `b63b1a9` ⊂) | **YES** |
| Findings register Crit/High | OPEN rows `AUD-R2-02-OS-CRIT-001`, `AUD-R2-02-OS-HIGH-001` | **YES** |
| Register ↔ Trivy consistency | Both show Crit/High open (consistent OPEN) | — |
| Register-alone Crit/High clear | **Insufficient / forbidden** (AUD-R3-05; gate enforces Trivy) | N/A (not claimed) |
| Software F-01 / F-02 / F-03 | **Closed** (necessary, not sufficient) | no (alone) |
| Access SSO JWT verify (sig/iss/aud/exp/nbf) | **PASS software** @ `fa92c31` — every protected request | no (alone) |
| Access SSO enrollment map (never auto-admin) | **PASS software** — unknowns denied; empty map fail-closed | no (alone) |
| Access SSO secure logout | **PASS software** — app session revoke + Access logout URL | no (alone) |
| AUD-R3-07 Access SSO DAST companion | **PASS** hermetic 10/10 @ `bec7c06`/`fa92c31` | no (alone) |
| AUD-R2-01 / primary authenticated DAST | Local Crit/High **0**; session suite 31/31 (Access-off) — tip CI green **not** claimed | tip CI still open |
| AUD-R2-02 library (python-pkg) | Crit/High/Medium **0** @ `e92507a` — does **not** clear OS Crit | no (alone) |
| AUD-R2-03 runtime | Landed @ `1b6bd18` — no Crit/High delta | no |
| Medium/Low `operator_approved[]` | **Empty** | **YES** (production residuals) |
| Live Cloudflare Access SSO Verified | **No** (Not verified) — primary browser IdP mandate | **YES** (P0) |
| Missing / stale / inconsistent evidence | None claimed clear without proof | fail-closed policy active |

**Why NO-GO:** Production-image Trivy evidence shows unresolved OS CRITICAL `CVE-2026-60002` (`openssh-client` **required**, Debian trixie **no FixedVersion**) plus 52 OS HIGH. Crit/High clear requires scanner evidence with CRITICAL=0 and HIGH=0 **and** a consistent findings register — **not** the register alone. No Crit/High waiver path exists. Access SSO software controls landed @ `fa92c31`, but **live Cloudflare Access enrollment remains Not verified**. Medium/Low production acceptance remains operator-PENDING.

**This report does not authorize merge, NUC deploy, freeze lift, live Cloudflare/prod mutation, Crit/High waiver, or operator residual-risk acceptance.**

---

## Supporting status (not production GO)

| Item | Verdict |
|------|---------|
| Software F-01 / F-02 / F-03 (SEC-16) | **Closed** @ `93631fc` (fail-closed Verified) — does **not** clear OS Crit/High |
| AUD-R2-01 authenticated DAST (local) | Crit/High = 0 (29/29 probes PASS) @ `7fb6a73` — tip CI not claimed green |
| AUD-R2-02 / R3-01 production image OS | **OPEN** — CRITICAL `CVE-2026-60002` + 52 HIGH; image `sha256:c48d94df…` |
| AUD-R2-02 production image **library** (python-pkg) | Cleared @ `e92507a` — Crit/High/Medium **0** (does **not** clear OS HOLD) |
| AUD-R2-03 generated-agent runtime | Landed @ `1b6bd18` — 5/5 local OK; NUC **NOT_CLAIMED** |
| Browser IdP | **Cloudflare Access JWT SSO** primary @ `fa92c31` (JWT/enrollment/logout **PASS software**); live enroll **Not verified** |
| Local public password recovery | **Cancelled** — superseded by Access SSO; no SMTP/forgot/reset public lifecycle |
| Offline NUC CLI password recovery | **Retained** — audited `jarvis_admin_init.py --force --operator` only |
| SSO evidence (Library) | store `docs/pr19-cloudflare-access-sso.md` |
| Operator Crit/High residual acceptance | **N/A / FORBIDDEN** — Crit/High must be fixed + re-scanned; never waived |
| Operator Medium/Low residual acceptance | **PENDING** — `operator_approved[]` empty |
| Confidence | High that OS CRITICAL is real/unfixed/required; software Crit/High remain Closed; authoritative decision = **NO-GO** |

---

## 1. Exact audited SHA

| Field | Value |
|-------|-------|
| **Branch tip / report tip** | `fa92c314981919eb1433756e02827f832008a3a2` (`fa92c31`) — Access SSO implementation |
| **Audited evidence baseline** | `6227ae0` ⊂ tip (OS Crit OPEN unchanged) |
| **SSO software tip** | `fa92c31` — `resolver/access_sso.py` + admin/UI/v238 wiring; evidence store `docs/pr19-cloudflare-access-sso.md` |
| **Evidence tip (image controls)** | `b63b1a9` ⊂ tip — remediating image rebind; OS Crit OPEN; library C/H/M = 0 |
| **Report tip (this file on #19)** | Branch HEAD after SSO JWT/enrollment/logout evidence fold |
| Production image bind tip | `b63b1a9` / tip bind `f51080a` ⊂ — image Id `sha256:c48d94dfe8110d15ed03e67bb5928acaba0cdbdf7f501b5a9e655b10f1caa9cd` |
| Prior evidence tip | `0a6ba39` AUD-R2-05/06; `8e9f3c8` AUD-04 docs+checksum; `552bed1` digest rebind |
| Software F-02 fail-closed tip | `93631fc` — F-02 Verified (ancestor; **not** production GO) |
| F-02 fail-closed content | `e1e6428` · bind `947e0f0` |
| F-01 content | `dde15f7` |
| F-03 / bind default | `cfb7fb6` |

### 1b. Artifact digests (SHA-256 @ evidence tip `0a6ba39` controls; tip HEAD for registers)

| Artifact | SHA-256 |
|----------|---------|
| `deploy/release-checksums.json` | `ddeaf4b89c5974337bfb4eed5a8fa64153aa536f067c777358e5da593449f3af` |
| `deploy/manifest.json` | `c38ca755e10aeafb847a10bd2d50af6fb6c5fcfb922b9eada20ab95cd7294a61` |
| `deploy/sec15-findings-register.json` | See tip §1c (AUD-R2-02 OS Crit/High **OPEN** rows) |
| `deploy/sec15-medium-low-acceptances.json` | `2679e45807b678ce2a4171f5d09b4ccb96fbd836f87c65e41ad729664507a63c` |
| `deploy/security-scanner-pins.json` | `5fc6d9ca4b490be25cd0c9eed3306a4fb46aaad8c4a9132db3ffeea123cc2a62` |
| `docs/aud-r2-02-production-image-digest.json` | Tip bind @ `b63b1a9`/`f51080a` — CRITICAL=1 HIGH=52 (see §1c) |
| `resolver/cloudflare_access.py` | `45ae4b53aed3068adf226db3717631b71f7713528ae2230b541463f4fc44817f` |
| `resolver/http_security.py` | `676d244b7994c080cb24e64bd50bf9341483685fc403cd61c16085f5ca2a4a7b` |
| `staging/Dockerfile.agent` | `ad8e02cb34d9f363d9a7e19004cc15283189981e5d60c2321922c3bd1aa186b0` |
| `staging/docker-compose.yml` | `843d28dcc1517ec14926d7b0da20bfae9b128f4a15aaa0bb8716ed2176bcdd67` |
| `.semgrep.yml` | `757a3e35fdff59622e5e3a4e39cfcd8745c142d209965499cff822b6f31d0540` |
| `.gitleaks.toml` | `b8750a28a9ca5f69aa023cc75165a562daa671e7066ac5233dfe76b1534eba4e` |
| `docs/jarvis-next-generation/CLOUDFLARE_ZERO_TRUST_MANUAL.md` | `7f5a6cbda9d0cfdcb87b3301030d6b4d6b3fb6131695ee45ed3e492be34cc3f1` |
| `docs/jarvis-next-generation/CLOUDFLARE_LIVE_ENROLLMENT.md` | `48ca918a42dadd06686f9ff09352ce6181ef6656d5c9d29203e9e83669715cd2` |
| `upgrades/upgrade-infraops-v237.py` | `bd1ec6384979cda122c816cd2117fc6a298e80078eb566616cd7d04aa0856c99` |
| `upgrades/upgrade-infraops-v238.py` | `25ee42013a1dd0f2c5377b5ce8e4e9675e347cbeea99c48866890904a6ffb0ef` |
| `docs/sec-12-cyclonedx-sbom.json` | `3fc1227fb90afe8ed85eec712461c1cfa5f1f29e057e1f7ae37f9f8a7a6224fb` |

Digests of this report and governance doc are recorded in §1c after they land on tip.

---

## 2. F-01 / F-02 / F-03 evidence

| ID | Was | Status | Evidence |
|----|-----|--------|----------|
| **IR-F01** | High | **Closed** | Unauth `GET /ready` probe-only (`probe:true`, `detail:auth_required`); no public `openai_secret_*` / stop / safety. Full posture behind `application_admin_authorized()`. Content `dde15f7`. `tests.test_sec_04_05_web_api` ReadyProbeAuthzTests OK. |
| **IR-F02** | High | **Closed (software Crit/High)** — fail-closed **Verified** | Production/release: `access_required()`; missing TEAM+AUD → `access_misconfigured()` → `origin_access_gate` deny (`cloudflare_access_misconfigured`); `JARVIS_CF_ACCESS_REQUIRED=0` ignored under prod. JWT when configured. Webhooks bypass JWT (Host+Bearer/HMAC). Default `JARVIS_HTTP_BIND=127.0.0.1`. Tests: `test_sec16_f02_access_failclosed` + `test_cloudflare_access_origin`. **Live CF Not verified.** |
| **IR-F03** | Med-High | **Closed** | Staging `USER 10001:10001` + `INFRAOPS_STAGING_BIND=127.0.0.1`; generated-runtime + deploy inject + `agent.env.example` loopback (`cfb7fb6`). `test_sec_1012_hardening` / `sec_1012_contracts` OK. |

### Medium residual (does **not** clear production NO-GO; **not** operator-approved)

- **Live Cloudflare Access JWT SSO Not verified** (`SEC15-ML-002` / CF Access SSO P0) — **primary browser IdP**; software JWT/enrollment/logout **PASS** @ `fa92c31`; live enroll **Not verified**; operator approval **PENDING**.
- **Public local password recovery cancelled** — no forgot/reset/SMTP/MFA-recovery-code surface when SSO verified; offline NUC CLI retained.
- **Staging CoreDNS omit NNP** — `dns1`/`dns2` only (`dns_hardening`: still `cap_drop: ALL` + `NET_BIND_SERVICE` + `read_only`); **agent retains** `no-new-privileges` — **not** F-03 reopen; residual **proposed**, not operator-approved.
- Manual checklist §10 / `CLOUDFLARE_ZERO_TRUST_MANUAL.md` + AUD-03 `CLOUDFLARE_LIVE_ENROLLMENT.md` (public interactive HOLD until production security acceptance) — complementary ops, never sole control.

---

## 3. Threat model (SEC-01) — trust boundaries

### 3a. Supersession (2026-12-13)

| Prior path | Decision |
|------------|----------|
| Public/local password recovery (forgot/reset tokens, SMTP, MFA recovery codes, email verify) | **Cancelled** — not pursued on PR #19 |
| Primary browser identity | **Cloudflare Access JWT SSO** (Zero Trust IdP) |
| When Access SSO is verified (TEAM+AUD + live enroll) | Local password-recovery **public surface removed** — browser auth is Access JWT at the edge/origin; no public forgot/reset/SMTP lifecycle |
| Offline NUC CLI | **Kept** — `scripts/jarvis_admin_init.py --force --operator …` for break-glass on-box only (audited; not a public HTTP surface) |
| Authoritative release | Remains **NO-GO** (OS Crit HOLD + live SSO Not verified + other gates) — **no Crit/High waive** |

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
| Cloudflare Access JWT (`Cf-Access-Jwt-Assertion`) | **Primary browser IdP** | Software **PASS** @ `fa92c31`; live enroll **Not verified** (P0 OPEN) |
| JWKS / TEAM+AUD / outage | Fail closed when required | Prod/release cannot disable via `JARVIS_CF_ACCESS_REQUIRED=0` |
| Enrollment map (`JARVIS_CF_ACCESS_ROLE_MAP` / file) | Claims→RBAC; never auto-admin | **PASS software**; empty map fail-closed |
| App session + CSRF + RBAC (SSO bootstrap) | Post-IdP app layer | **PASS software** — password login `401 sso_required` when SSO primary |
| Secure logout | App session revoke + Access logout URL | **PASS software** |
| Public forgot / reset / SMTP / MFA recovery codes | Local password recovery | **Cancelled / removed when SSO verified** |
| HTTP `POST /auth/recovery` | Privileged admin recovery API | Admin-only; machine opt-in; **not** a public recovery IdP |
| Offline NUC CLI `jarvis_admin_init.py --force` | Break-glass | **Retained** |
| Webhook Bearer/HMAC | M2M | Never Access JWT; never authorizes recovery |

### 3d. Concrete Access SSO evidence @ `fa92c31`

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
| **Access SSO (primary IdP)** | `fa92c31` — TEAM+AUD + valid JWT or deny; `JARVIS_CF_ACCESS_SSO` | Live enroll Access app + MFA; set `JARVIS_CF_ACCESS_ROLE_MAP` before cutover |
| **Enrollment map** | Never auto-admin; empty map fail-closed | Populate enrolled identities→roles; verify unknowns denied |
| **Secure logout** | App revoke + Access logout URL | Confirm live Access logout URL works |
| **Local public password recovery** | Superseded — do **not** expose forgot/reset/SMTP | Keep public recovery surface absent when SSO verified |
| **Offline NUC CLI** | `jarvis_admin_init.py --force --operator` | Break-glass only; audit operator id; rotate MFA |
| **Grafana webhook** | `POST /grafana-webhook` (+ alias) | Split hooks host; never admin token |
| **Authorized recovery** | Webhook never authorizes recovery | Freeze/shadow until recovery acceptance elsewhere |

---

## 5. SEC-01…17 rollup

| ID | Theme | Result |
|----|-------|--------|
| SEC-01 | Threat model | **PASS** — Access JWT SSO primary IdP; public password recovery cancelled; offline NUC CLI retained |
| SEC-02 | AuthN (Access JWT SSO primary; app session layered; lockout) | **PASS software** @ `fa92c31` — login `sso_required` when SSO primary; no public forgot/reset/SMTP |
| SEC-03 | AuthZ RBAC | **PASS software** — enrollment map→role; `access` identity kind; unknowns denied |
| SEC-04 | Web ASVS (headers, logout CSRF) | **PASS software** — secure logout + Access logout URL |
| SEC-05 | API (rate, errors, staging Bearer, `/ready` probe) | **PASS software** |
| SEC-06 | CF Access JWT SSO / edge | **PASS software** @ `fa92c31` — JWT/JWKS/enrollment/logout; **live enroll Not verified** (P0) |
| SEC-07 | Webhooks M2M | **PASS software** |
| SEC-08 | AI / agentic authz | **PASS software** |
| SEC-09 | Recovery / supervisor ACL | **PASS software** |
| SEC-10 | Secrets / rotation | **PASS software** |
| SEC-11 | Containers | **PASS software** — F-03 Closed; CoreDNS NNP residual Medium scoped |
| SEC-12 | Supply / SBOM / scanners | **PASS software** — tip CI fail-closed |
| SEC-13 | Security monitoring | **PASS** |
| SEC-14 | Mandatory E2E | **PASS** |
| SEC-15 | CI gates + register | OS Crit/High **OPEN** (Trivy evidence); ML rows **proposed** only; register≠sole Crit/High clear (AUD-R3-05) |
| SEC-16 | Independent review | **PASS software** — F-02 fail-closed Verified; overall production still **NO-GO** |
| SEC-17 | Consolidated acceptance | **This document — authoritative decision NO-GO** (AUD-R3-05) |

---

## 6. Remaining findings

### Blocking Crit/High clear (OPEN — not waivable)

| ID | Sev | Status | Note |
|----|-----|--------|------|
| AUD-R2-02-OS-CRIT-001 / `CVE-2026-60002` | **Critical** | **OPEN** | openssh-client **required**; Debian trixie **no FixedVersion**; **never waive** |
| AUD-R2-02-OS-HIGH-001 | **High** | **OPEN** | 52 OS HIGH @ tip Trivy digest (was 61; FixedVersion apt path partial) — **never waive** |

### Medium/Low (proposed only — production needs operator approval)

| ID | Sev | Status | Note |
|----|-----|--------|------|
| Live CF Access SSO enroll / attest | **Medium→P0** | Residual / **proposed** | Software JWT/enrollment/logout **PASS**; **live** enroll / MFA policy still **Not verified** |
| Staging CoreDNS omit NNP | **Medium (scoped)** | Residual / **proposed** | dns1/dns2 only; agent retains NNP; contracts PASS |
| SEC15-ML-002 | Medium | **Proposed (CI register)** | No live CF in CI — **not** operator-approved |
| IR-F04 webhook neg. HTTP | Medium | Partial / **proposed** | Follow-on coverage |
| Tip CI scanners | Medium | Partial | Fail-closed; do not waive; AUD-R2-06 pins landed §6b |
| Host forge / `__Host-` / baseline `source/app.py` | Low–Med | Residual / **proposed** | Access + never deploy baseline bare |
| Prod Compose root UID | Low–Med | Residual / **proposed** | Staging non-root Closed |
| SEC15-ML-001 / ML-003 | Low | **Proposed (CI register)** | Audit≠HSM; RBAC residual — **not** operator-approved |

Software F-01/F-02/F-03 Crit/High remain **Closed**. Medium/Low above are **proposed** only until operator signs §6a `operator_approved[]`.

---

## 6a. Risk acceptance governance (AUD-R2-04 + AUD-R3-05)

**Hard rules**

1. **Agents must not approve residual risks for the operator.** Agent/CI text may only **propose**.
2. **Proposed ≠ operator-approved.** CI register rows in `deploy/sec15-medium-low-acceptances.json` (`acceptance_class=proposed_ci_register`) satisfy the **software/CI** Medium/Low recording gate only.
3. **Operator-approved** Medium/Low acceptance requires **all** of: rationale, ownership (`owner`), expiration (`expires_at`), operator identity, `approved_at` — recorded under `operator_approved[]` (currently **empty**) and mirrored here.
4. **Never waive Critical or High.** Crit/High must be **fixed and re-evidenced** (Trivy digest CRITICAL=0 and HIGH=0, consistent register). Crit/High must **never** appear in the Medium/Low register; agents and operators must **never** place Crit/High in `operator_approved[]`.
5. **Crit/High clear is evidence-derived.** Manually marking the findings register `resolved`/`fixed`/`closed` without matching Trivy evidence is **invalid** and fail-closed (`scripts/sec15_security_gates.py`).

### Crit/High remediation path (NOT acceptance — no waiver)

| Field | AUD-R2-02-OS-CRIT-001 (`CVE-2026-60002`) | AUD-R2-02-OS-HIGH-001 |
|-------|------------------------------------------|------------------------|
| Severity | **Critical** | **High** (rollup 61) |
| Status | **OPEN** — must fix | **OPEN** — must fix |
| Evidence | Trivy digest CRITICAL=1 | Trivy digest HIGH=61 |
| Remediation options | (1) Rebuild when Debian publishes fixed openssh; (2) **operator-authorized** SSH-stack migration off OpenSSH client + re-scan showing Crit/High 0 | apt upgrade FixedVersion pkgs in `MANAGED_DOCKERFILE` + re-bind digest; await Debian for remainder |
| Waiver / residual acceptance | **FORBIDDEN** | **FORBIDDEN** |
| Agent approval | **FORBIDDEN** | **FORBIDDEN** |

Authoritative decision remains **NO-GO** until Trivy + consistent register show Crit/High clear **and** remaining production gates (operator Medium/Low, tip CI, live CF as applicable) pass. There is **no** Crit/High residual-acceptance shortcut.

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
| Staging agent base | `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` | `staging/Dockerfile.agent` | Built image Id → `staging-agent-image-id.txt` (tip CI) |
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
| `tests.test_access_sso` | Landed @ `fa92c31` — JWT/enrollment/spoof/outage/UI contracts (Library SSO evidence **PASS**) |
| `tests.test_sec_04_05_web_api` | **OK** |
| `tests.test_sec_1012_hardening` | **OK** |
| `scripts/sec_1012_contracts.py` | **PASS** |
| SEC-15 register | Crit/High **OPEN** rows for AUD-R2-02 OS — **not** sole Crit/High authority (AUD-R3-05) |
| SEC-15 Trivy evidence | Digest CRITICAL=1 HIGH=52 → Crit/High **not clear**; gate fail-closed |
| SEC-15 ML register | Proposed CI rows only; `operator_approved=[]` |
| Source-security `openai_key` | **Cleared** — hermetic DAST fixture is `ci-fixture` (no `sk-` shape) |
| Semgrep / Gitleaks / Trivy / ZAP | Jobs in `.github/workflows/m610-security.yml`; tip outcomes fail-closed; pins §6b |
| AUD-R2-01 / primary authenticated DAST | Local Crit/High **0**; Access-off session suite **31/31**; tip CI not claimed |
| AUD-R3-07 Access SSO DAST companion | Hermetic **10/10 PASS** (`bec7c06`/`fa92c31`) — JWT accept/deny, spoof, webhook, health |
| AUD-R2-02 production image Trivy | Rebound @ `b63b1a9`/`f51080a` — **python-pkg C/H/M = 0**; OS Crit/High **OPEN** — **HOLD, not waived** |
| AUD-R2-03 generated-agent runtime | Landed @ `1b6bd18` — 5/5 local; SYNTHETIC/SIMULATED; NUC NOT_CLAIMED |
| Live CF Access SSO enroll / pen-test | **Not executed** / **Not verified** |
| `sec15_security_gates.authoritative_release_decision` | Always **NO-GO** from this evaluator; `release_authorized=false` |

---

## 8. SBOM

| Item | Path / status |
|------|---------------|
| CycloneDX 1.6 (8 components) | `docs/sec-12-cyclonedx-sbom.json` |
| Lockfile | `requirements-integrations.lock.txt` pinned |
| npm | N/A |

---

## 9. Independent verification (SEC-16)

| Field | Value |
|-------|-------|
| Authoritative production decision | **NO-GO** (AUD-R3-05; matches §Authoritative release decision) |
| F-01 / F-02 / F-03 | **Closed** (F-02 fail-closed Verified) — not production GO |
| AUD-R2-01 DAST | Local Crit/High **0** |
| AUD-R2-02 OS Crit | **OPEN** — openssh required; CVE-2026-60002 unfixed |
| AUD-R2-02 library | **Cleared** @ `e92507a` (python-pkg C/H/M = 0) |
| AUD-R2-03 runtime | Landed — no Crit/High impact |
| Access SSO software (JWT/enrollment/logout) | **PASS** @ `fa92c31` — store `docs/pr19-cloudflare-access-sso.md` |
| Live CF Access SSO | Explicitly **Not verified** (primary IdP mandate) |
| Public password recovery | **Cancelled / superseded** by Access SSO |
| Offline NUC CLI | **Retained** |
| Operator Medium/Low acceptance | **PENDING**; Crit/High never waived |
| Library report | store `docs/pr19-independent-security-review.md` |

---

## 10. Manual Cloudflare checklist (docs only)

Source: `docs/jarvis-next-generation/CLOUDFLARE_ZERO_TRUST_MANUAL.md`

- [ ] Tunnel → loopback only (`JARVIS_HTTP_BIND=127.0.0.1`)
- [ ] Confirm :8090 **not** WAN-reachable without tunnel
- [ ] Access app as **primary browser IdP** + MFA; set `JARVIS_CF_ACCESS_TEAM` + `JARVIS_CF_ACCESS_AUD`
- [ ] Set `JARVIS_CF_ACCESS_ROLE_MAP` / enrollment file; confirm unknowns denied (never auto-admin)
- [ ] Verify Access JWT / JWKS / logout / Access-outage **fail-closed** (**live** — software already PASS @ `fa92c31`)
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
- [x] Authoritative decision locked to evidence matrix → **NO-GO** @ tip (baseline `6227ae0`; AUD-R3-05)
- [x] Crit/High waiver path removed (agents + operators)
- [x] Medium/Low proposed vs operator-approved separation retained; agents cannot approve
- [x] Crit/High clear requires Trivy digest evidence (not register alone) — gate + docs
- [x] AUD-R2-06 scanner/image digest pins + continuous daily scan landed (§6b)
- [x] AUD-R2-01 authenticated DAST landed — local Crit/High **0** noted
- [x] AUD-R2-03 runtime integration noted @ `1b6bd18` (no Crit/High impact)
- [x] AUD-R2-02 library inventory cleared @ `e92507a`; OS Crit **OPEN** unchanged
- [x] Threat model supersession: CF Access JWT SSO primary IdP; public password recovery cancelled; offline NUC CLI retained
- [x] Access SSO software @ `fa92c31` — JWT verify, enrollment map, secure logout, AUD-R3-07 10/10 (live enroll still **Not verified**)
- [ ] Debian openssh rebuild **or** operator-authorized SSH migration + re-scan → Trivy CRITICAL=0 and HIGH=0
- [ ] Findings register reconciled to matching Trivy clear (never register-alone)
- [ ] Live CF Access SSO verified (enrollment/MFA/logout/outage) — P0
- [ ] §10 CF checklist with operator evidence
- [ ] Operator-approved rows in §6a / `operator_approved[]`
- [ ] Tip CI green claimed with artifacts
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
| 2026-12-13 ~14:45 CET | AUD-R2-02: openssh **required**; no Debian fix → Crit/High clear **NO-GO** |
| 2026-12-13 ~14:46 CET | Tip → `1b6bd18` (**AUD-R2-03** runtime); no Crit/High delta; **NO-GO** unchanged |
| 2026-12-13 ~15:10 CET | Tip CI `sec15-security-gates`: keep OPEN on `unresolved_crit_high` (CVE-2026-60002) |
| 2026-12-13 ~15:13 CET | Tip → `e92507a`: AUD-R2-02 **library** Trivy cleared; OS Crit **OPEN** — **not waived** |
| 2026-12-13 ~15:35 CET | **AUD-R3-05:** single authoritative **NO-GO**; remove contradictory SECURITY GO wording; Crit/High never waive; Medium/Low need operator approval; release status from Trivy+evidence (fail closed); gate no longer register-alone |
| 2026-12-13 ~15:55 CET | **SSO supersession:** password recovery cancelled; CF Access JWT SSO = primary browser IdP; local public recovery removed when SSO verified; offline NUC CLI retained; authoritative **NO-GO** kept; tip evidence HIGH=52 |
| 2026-12-13 ~16:00 CET | Tip → `fa92c31`: fold concrete Access SSO JWT/enrollment/logout + AUD-R3-07 10/10 evidence into SEC acceptance; **live enroll Not verified**; authoritative **NO-GO** kept |

---

## 1c. Report / governance / register digests (at tip)

| Artifact | SHA-256 |
|----------|---------|
| `docs/pr19-security-acceptance-report.md` | See tip blob (`git rev-parse HEAD:docs/pr19-security-acceptance-report.md`) |
| `docs/pr19-aud-r3-05-governance.md` | See tip blob |
| `docs/sec-12-cyclonedx-sbom.json` | `3fc1227fb90afe8ed85eec712461c1cfa5f1f29e057e1f7ae37f9f8a7a6224fb` |
| `docs/aud-r2-02-production-image-digest.json` | `7afa38890e958393c68bbe109500c3de76ad303e56041db1a9e0315e39fa8520` |
| `resolver/access_sso.py` | `c479efc47996f2d1d40d99a67b4d02150bbeab0fadbbcc2c39de0cc708856079` |
| `tests/test_access_sso.py` | `bf9c7738dd5f1b715c71cb3200d5d02acd8fc231f6a39d4f26ec40129a62f568` |
| `deploy/sec15-medium-low-acceptances.json` | `2679e45807b678ce2a4171f5d09b4ccb96fbd836f87c65e41ad729664507a63c` |
| `deploy/sec15-findings-register.json` | `ddca4d66cec8da9a61dd54c2e0ff8dc91e99099070ec9ff3ce3b812daa9d52ee` |
