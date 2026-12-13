# AUD-R3-07 — Authenticated *active* OWASP ZAP DAST (PR #19)

**Timezone:** Europe/Bratislava  
**PR:** [#19](https://github.com/markMaly/infraops-ai/pull/19) · `feature/jarvis-next-generation`  
**Rules:** no new PR · no production scan · no Crit/High waive · public `/health` `zap-isolated-rc` **untouched**

## Verdict

**PASS (local isolated RC).** Authenticated *active* ZAP Automation Framework against generated V2.38 RC.

| Gate | Result |
|------|--------|
| Boundary probes (incl. Access SSO) | **PASS** (coverage complete) |
| ZAP `activeScan` + `failOnError: true` + `exitStatus` High | **PASS** (`execution_ok`) |
| Crit / High unresolved | **0 / 0** |
| Auth valid throughout scan | **PASS** |
| Physical mutations | **0** |
| Authenticated `/budget` functional | **PASS** (R3-03 flatten) |
| Public password-recovery DAST | **OFF** (P0 Access SSO supersession) |

## Audited tip

| Field | Value |
|-------|--------|
| Tip | `1a8a4e980a784feb2b0e05ebac405c1da068262e` (`1a8a4e9` — CF Access SSO supersedes public password recovery) |
| Generated RC agent SHA-256 | `ed36c38fd7d6ce4de5a63c3f0fe46c724438cf79c56c5b2160af75d45c91f5e2` |
| Target | `http://127.0.0.1:8090` (session DAST) + Access sibling `:8091` |
| Production scan | **No** |
| Host eUID | non-root (1000) |

## Access SSO surface (P0 supersession)

Public forgot/reset / recovery / MFA enrollment DAST was **not** extended. Companion probes on Access-enforced sibling RC:

| Probe | Intent |
|-------|--------|
| `access_jwt_missing_interactive_denied` | Missing `Cf-Access-Jwt-Assertion` → 401 |
| `access_jwt_forged_spoof_denied` | Forged / `alg=none` / garbage JWT → 401 |
| `access_proxy_ip_spoof_ignored` | `X-Forwarded-*` / `CF-Connecting-IP` never grant access |
| `access_direct_origin_bypass_denied` | Hit origin without CF proxy JWT → 401 |
| `access_webhook_bypasses_jwt` | Machine webhook Bearer still works without Access JWT |
| `access_loopback_health_without_jwt` | Loopback `/health` tunnel probe path |
| `access_admin_bearer_without_jwt_denied` | Integration admin Bearer ≠ Access bypass |
| `access_jwt_valid_accepts_inprocess` | Hermetic RS256+JWKS positive path (no live CF) |
| Logout + viewer role boundary | Session logout deny + viewer cannot admin write |

## ZAP alert summary (this run)

| Risk | Count |
|------|------:|
| Critical | 0 |
| High | 0 |
| Medium | 2 |
| Low | 3 |
| Informational | 4 |

Medium residuals (CSP / similar) are **not** waived to green; Crit/High remain fail-closed.

## Deliverables on #19

| Path | Role |
|------|------|
| `scripts/zap_authenticated_dast.py` | Active DAST harness + Access SSO probes |
| `deploy/zap/authenticated-dast.yaml` | AF plan (`activeScan`, `failOnError`, spoof/logout requestors) |
| `.github/workflows/m610-security.yml` | `zap-authenticated-dast` Crit/High + Access SSO evidence gates |
| `scripts/sec_1012_contracts.py` | Plan/workflow contracts |
| `tests/test_zap_authenticated_dast_harness.py` | Harness contracts |

## Stance

No merge / NUC / deploy / Crit/High waive from this slice. Live Cloudflare Access enrollment remains **Not verified** (software origin gate exercised hermetically).
