<!-- In-tree copy of Library Phase 0 pack. Lane B stacked draft on PR #19.
Exact image sha256:f98a2ed9 is V2.38-only — this tree must not rebuild or rebind it.
JI-01…15 façades are NOT complete. -->

# JARVIS V2.39 — Technical debt baseline (measured)

**Method:** read-only git ls-files + AST McCabe-ish visitor + `resolver.architecture.dependency_graph` + `scripts/architecture_boundaries.py` + GitHub Actions `tests` job logs.  
**Checkout:** `feature/jarvis-next-generation` @ **`1def006ef864c289c96ab48f648a47b228b2b762`** (`1def006`).  
**When:** 2026-12-13 Europe/Bratislava.  
**Not fabricated.** Coverage is from CI on this SHA, not a local suite rerun.

Software **content pin** for Exact payload remains `377bf65`. `1def006` is a **docs successor** after that pin. LOC of `resolver/runtime.py` matches AUD-R6-08 (**3820**).

---

## Identity

| Item | Value |
|------|--------|
| Branch measured | `feature/jarvis-next-generation` (PR #19) |
| SHA | `1def006ef864c289c96ab48f648a47b228b2b762` |
| pyproject | 2.38.0 |
| Tracked files | **1058** |
| Tracked LOC (all text) | **212971** |
| Architecture boundaries | **ARCHITECTURE_BOUNDARY_OK** (exit 0) |

---

## LOC by class (generated separated from source)

Line counts = newline counts on **git-tracked** files (UTF-8 / replace). Binary omitted.

| Class | Files | LOC | Python files | Python LOC | Notes |
|-------|------:|----:|-------------:|-----------:|-------|
| **resolver/** (product domain) | 333 | 69561 | 333 | 69561 | Source of truth for engines |
| **ui/** | 9 | 7096 | 2 | 1235 | `index.html` 3239 · `ux-overhaul.js` 1956 |
| **scripts/** | 57 | 20790 | 57 | 20790 | Install, DAST, gallery, preflight |
| **deploy/** | 26 | 1561 | 0 | 0 | Manifest, systemd, checksums |
| **staging/** | 28 | 4018 | 9 | 3213 | Hermetic harness, not NUC |
| **upgrades/** | 20 | 5823 | 20 | 5823 | Flatten/patch chain (generated-agent **source**) |
| **source/** (**generated seed**) | 2 | 1675 | 2 | 1675 | `app.py` **1623** · executor seed **52** |
| **tests/** | 435 | 67401 | 434 | 67296 | `test_*.py` **428** |
| **docs/** (in-repo) | 124 | 12363 | 0 | 0 | Not this Library pack |
| **other** (dashboards, monitoring, locks, README) | 19 | 20638 | 0 | 0 | `dashboards/infra-noc-v8.json` **16887** |
| **.github** | 8 | 2123 | 0 | 0 | Workflows |
| **Sum tracked** | **1058** | **212971** | | | |

### How to read “prod / generated / test / docs”

| Label | This baseline | LOC |
|-------|----------------|-----|
| **Prod source** | `resolver/` + `ui/` + `deploy/` + `scripts/` + `staging/` | **103026** (453 files; Python 94799) |
| **Generated seed in git** | `source/` | **1675** |
| **Generated at install (not a git tree)** | Flattened Exact `app.py` from upgrade chain | Agent SHA `b838674e…` inside image `sha256:f98a2ed9…` — **not** LOC-counted here (binary image) |
| **Upgrade scripts** (generator) | `upgrades/` | **5823** |
| **Test** | `tests/` | **67401** |
| **Docs (repo)** | `docs/` | **12363** |

Do **not** add `source/app.py` into `resolver/` totals. Do **not** treat Exact tar under store `artifacts/final-rc/` as this SHA’s working tree (gitignored `/artifacts/` in repo; **0** files in this checkout).

UI bytes: `ui/index.html` **272758** · `ux-overhaul.js` **114632** · `ux-overhaul.css` **30347**.

---

## Resolver scale

| Metric | Count |
|--------|------:|
| Flat `resolver/*.py` | **247** |
| Package `resolver/**/*.py` (not flat) | **86** |
| Total resolver Python | **333** |
| Graph modules / edges | **333** / **2267** |
| `application/use_cases` modules | **16** |
| Presentation Python | **4** files / **41** LOC |
| Upgrade scripts `upgrade-infraops-*.py` | **18** (v222–v238 + cloudflare-read) |

Layer LOC: domain **467** · application **7317** · infrastructure **343** · presentation **41** · architecture **1322** · bootstrap **67**. Most product still lives in **flat** modules.

---

## Oversized modules

Threshold: **≥800** LOC. **25** tracked Python files. **12** under `resolver/` (matches AUD-R6-08).

### resolver/ ≥800

| LOC | Path | AST functions | sum CC | max CC | mean CC |
|----:|------|--------------:|-------:|-------:|--------:|
| **3820** | `resolver/runtime.py` | 117 | 1736 | **252** (`resolver_tick`) | 14.84 |
| 1967 | `resolver/software_rollback_contracts.py` | 25 | 292 | 85 | 11.68 |
| 1656 | `resolver/application/orchestration/runtime_integration.py` | 36 | 252 | 47 | 7.00 |
| 1601 | `resolver/adapter_priority.py` | 24 | 336 | 73 | 14.00 |
| 1462 | `resolver/admin_browser_auth.py` | 56 | 358 | 33 | 6.39 |
| 1321 | `resolver/execution_admission.py` | 15 | 258 | 76 | 17.20 |
| 1164 | `resolver/production_device_adapters.py` | 28 | 313 | 60 | 11.18 |
| 1136 | `resolver/hybrid_ai_engine.py` | 24 | 192 | 47 | 8.00 |
| 986 | `resolver/network_collectors.py` | 16 | 297 | 44 | 18.56 |
| 963 | `resolver/production_adapter_runtime.py` | 18 | 212 | 46 | 11.78 |
| 870 | `resolver/enrollment_lifecycle.py` | 24 | 165 | 50 | 6.88 |
| 854 | `resolver/network_protocol_transports.py` | 40 | 212 | 23 | 5.30 |

`runtime.py` hot functions (same visitor): `resolver_tick` **252** · `resolver_service_tick` **70** · `resolver_ai` **65** · `resolver_ingest` **53** · `resolver_multi_event_sequence` **53** · `resolver_network_auto_tick` **53**.

### Other ≥800 (not resolver)

| LOC | Path |
|----:|------|
| 2682 | `scripts/deploy.py` |
| 1681 | `scripts/zap_authenticated_dast.py` |
| 1623 | `source/app.py` (generated **seed**) |
| 1553 | `staging/agent_entrypoint.py` |
| 1458 | `upgrades/upgrade-infraops-v238.py` |
| 1447 | `tests/test_grafana_webhook_generated_runtime_e2e.py` |
| 1432 | `scripts/aud_r4_08_prod_staging_accept.py` |
| 1264 | `scripts/capture_ui_acceptance_gallery.py` |
| 1067 | `tests/test_software_rollback_contracts.py` |
| 926 | `tests/test_enrollment_lifecycle.py` |
| 918 | `tests/test_aud_r2_03_generated_agent_runtime.py` |
| 906 | `scripts/production_readiness.py` |
| 808 | `tests/test_aud_001_028_remediation.py` |

Cyclomatic method: AST counts `If`/`For`/`While`/`Except`/`Assert`/`IfExp`/`Match`/`BoolOp` extra terms/`comprehension` + 1 per function. **Not** radon. Comparable across this pack only.

Also high max-CC below 800: `resolver/forward_recovery.py` max **140** (605 LOC) · `continuous_adapters.py` max **95** (663 LOC).

---

## Import cycles

Four SCCs with size ≥ 2. Gate still **OK** because only the documented exception touches clean layers.

1. **Excepted (keep until Phase 7 lazy-import):** `adapter_priority` ↔ `production_adapter_runtime` ↔ `runtime_integration` ↔ `continuous_adapters` ↔ `technitium_autonomous_recovery` ↔ `technitium_recovery`.  
2. Legacy (not clean-layer): `dns_operator_release` ↔ `dns_recovery_acceptance`.  
3. Legacy: `candidate_recovery_coordination` ↔ `dns_peer_protection` ↔ `executor_guard`.  
4. Legacy: `continuous_inspection` ↔ `mikrotik_poe_recovery` ↔ `mikrotik_port_recovery` ↔ `operator_config` ↔ `remote_site_agent` ↔ `worker_inputs`.

Wildcard imports: **none**. New cycles outside the exception: **forbidden**.

---

## Coverage (CI, obtainable)

Job: `tests` on run [49149868779](https://github.com/markMaly/infraops-ai/actions/runs/49149868779) · check `151194058078` · SHA **`1def006`** · conclusion **success**.

`coverage report` (`--source=resolver,upgrades,scripts`, branch on):

| | Stmts | Miss | Branch | BrMiss | Cover |
|--|------:|-----:|-------:|-------:|------:|
| **TOTAL** | **50386** | **13544** | **22526** | **5120** | **70%** |

Gate in `.github/workflows/resolver-tests.yml`: `--fail-under=70`. Tip sits **on** the gate.

File highlights from the same report:

| File | Cover |
|------|------:|
| `resolver/runtime.py` | **54%** (3029 stmts / 1315 miss / 1402 branches / 281 br-miss) |
| `scripts/deploy.py` | **57%** (1652 / 662) |
| `upgrades/upgrade-infraops-v238.py` | **75%** (276 / 55) |
| `upgrades/migration_framework.py` | **77%** (146 / 27) |

Safety-critical subset (`--fail-under=95` on enrollment/worker_diagnostics, `--fail-under=85` on acceptance/DNS) **ran in that job** but the log tail used here did **not** include those TOTAL lines. **Not guessed.** Re-read artifact `resolver-branch-coverage` / `safety-critical-coverage.txt` when implementing Phase 7.

Local `.coverage` / `coverage.xml`: **absent** in this checkout. Do not cite a local percentage.

---

## Named residuals carried into V2.39 (not V2.38 rework)

| ID | Measurement / fact | V2.39 disposition |
|----|--------------------|-------------------|
| **Runtime monolith** | 3820 LOC, CC max 252, cover 54% | Phase 7 extract; not JI-functional blocker |
| **TEMPORARY cycles** | 1 excepted 6-module SCC | Phase 7 lazy-import |
| **TD-08** | `execute_migration_plan` **not** in `deploy.py` (honesty test pins this) | Phase 7 optional dual journal |
| **BUG-FR-057** | P2 login/chrome | Slot 13 optional; not Intelligence DoD |
| **JI façades** | 0 functional / 5 façade / 10 panel | **This release’s product** — see CAPABILITY_MATRIX |
| **Unconditional `features_extended`** | IDs listed when panels unused/unavailable | Phase 1 honesty |
| **JI-03 copy** | “Learning records outcomes only” unimplemented | Phase 1 + M3 |
| **Provider `recommend` stubs** | Honest hermetic stubs in `ai_providers.py` | M12 real transports through hybrid engine |
| **Flatten `_call` ×4** | Intentional | Keep until package runtime |
| **Presentation empty** | 41 LOC | Grow for **new** V2.39 routes; still embed |
| **UI dual-source** | Mitigated by `build_ui.py` | Keep gate |
| **Upgrade sprawl** | 18 versioned scripts; v238 **1458** LOC | New `upgrade-infraops-v239.py` after merge — **do not patch v238 RC** |
| **BUG-V238-PROD-001** | Agent import vs HTTP process; MikroTik backup CLI/systemd | **Not this PR.** V2.38.1 P0 hotfix from `main`. A-V239-07 = design note on #23 only; no cherry-pick either way |

V2.38 already **fixed** (do not re-open as V2.39 epics): BUG-FR-001…056, GET cascade no-target fail-closed, dead twins deleted, dual-budget DDL ban, privilege isolation, invent-refuse discovery.

---

## Complexity visitor caveat

The visitor is a **local AST approximation**, not McCabe radon. Use it to rank extract targets (`resolver_tick` first), not as a contractual metric in CI unless slot 12 adds the same script.
