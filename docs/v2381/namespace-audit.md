# V2.38.1 P0.1 — Namespace audit

**Baseline:** `origin/main` @ `38e3893 (seed audit from 762e8ad Exact)` (#19 merge, V2.38 released)  
**Exact:** `sha256:f98a2ed9…` · agent `b838674e…` · executor `8017fc96…`  
**Prepared chain:** v230→v237→v238 (`patch_agent` / `patch_executor`) — **byte-identical** to Exact agent; executor SHA matches release pin  
**Scope:** Exact image `app/app.py` + prepared agent/executor + `resolver/` / `source/`  
**Out of scope:** V2.39 / PR #23 · Exact rebuild · NUC deploy · E-Stop clear · physical writes · architecture remediation (sibling hotfix)

Machine-readable twin: [`namespace-audit.json`](./namespace-audit.json) (repo-canonical; no Cursor absolute paths)

---

## Verdict

Confirmed **213** duplicated top-level names: **145** agent + **68** executor.

| Artifact | Dup names | Identical body | Divergent |
|----------|-----------|----------------|-----------|
| Agent (Exact/prepared) | 145 | 132 | **13** |
| Executor (prepared=pin) | 68 | 68 | **0** |

**P0 live defect:** `_connect` — three incompatible SQLite openers flattened into one globals slot. Active impl = **Grafana Sync** (`resolver.grafana_alert_reconciliation`). Shadowed: **Operator Config** + **Hybrid AI / Cloud Budget**. This is the Operator Config / Cloud Budget / Grafana Sync collision.

**Security-critical duplicates** from the kickoff list are present and mostly **body-identical tip refreshes** (still security-sensitive: a divergent future embed would silently retarget write gates). `_connect` is the incompatible reliability/security defect today.

---

## `_connect` (priority)

| # | Lines (agent) | Source module | Signature / behavior | Active? |
|---|----------------|---------------|----------------------|---------|
| 0 | 27241–27243 | `resolver.operator_config` | `(database=None)` → `_db_path()`; plain `sqlite3.connect` | No |
| 1 | 49407–49417 | `resolver.hybrid_ai_engine` | `(database: str)`; `globals().get('sqlite_connect')` then busy_timeout=30000 | No |
| 2 | 53678–53681 | `resolver.grafana_alert_reconciliation` | `(database: str \| Path)`; `_BUSY_TIMEOUT_MS`; **no** `sqlite_connect` hook | **Yes** |

**Callers (17):** Operator Config (`operator_config_*`), Cloud Budget / Hybrid (`cache_*`, `reserve_cloud_budget`, `settle_cloud_reservation`, `record_token_usage`, `budget_dashboard`, `ensure_hybrid_ai_schema`, …), Grafana Sync (`ensure_grafana_sync_schema`, `record_sync_health`, `reconcile_grafana_alerts`, …).

**Arity today:** all 17 sites pass `database` (no zero-arg `TypeError` in Exact bodies). Failure is **semantic override**:

1. Hybrid loses `sqlite_connect` injection.
2. Operator Config loses `database=None` / `_db_path()` default.
3. All three features now depend on Grafana’s `_BUSY_TIMEOUT_MS` living in globals.
4. Any later divergent embed silently changes locking/auth for all three.

**Source note:** `resolver.software_recovery_ledger` already avoids this pattern with a uniquely named ledger opener — evidence the collision was known.

**Sibling hotfix direction (do not apply here):** per-module connectors (`operator_config_connect` / `hybrid_connect` / `grafana_connect`) or stop flattening private helpers into one namespace. Do not rely on embed order.

---

## Security-critical symbols (kickoff list)

| Symbol | Agent | Executor | Active origin | Classification |
|--------|-------|----------|---------------|----------------|
| `assert_write_allowed` | ×2 identical | ×2 identical | `recovery_authority` | security-sensitive identical |
| `require_write_authority` | ×2 identical | ×2 identical | `recovery_authority` | security-sensitive identical |
| `authorize_transport_write` | ×2 identical | ×2 identical | `recovery_authority` | security-sensitive identical |
| `claim_execution` | ×2 identical | ×2 identical | `execution_admission` | security-sensitive identical |
| `finalize_execution` | ×2 identical | ×2 identical | `execution_admission` | security-sensitive identical |
| `_claim_before_production_write` | ×2 identical | ×3 identical | `production_device_adapters` | security-sensitive identical |
| `_finalize_production_write` | ×2 identical | ×3 identical | `production_device_adapters` | security-sensitive identical |
| `production_service_write` | ×2 identical | ×3 identical | `production_device_adapters` | security-sensitive identical |
| `trusted_agent_database` | ×1 (not dup) | ×1 | `executor_guard` | OK single |
| `unified_executor_stop_active` | ×1 (not dup) | ×1 | `executor_guard` | OK single |
| `should_auto_approve_repair` | ×2 identical | absent | `chat_extensions` | security-sensitive identical (agent) |

**Impact:** With identical bodies, Exact currently executes the intended tip copy. Residual risk is architectural — tip re-embeds + last-wins means a bad upgrade can weaken E-Stop / claim / finalize / auto-approve without a NameError. Executor lacks `should_auto_approve_repair` (agent-only AI path).

---

## Other agent divergent duplicates (13)

### Incompatible (5) — not intentional tip shadows

| Symbol | Shadowed → Active | Risk |
|--------|-------------------|------|
| **`_connect`** | operator_config → hybrid → **grafana** | P0 — see above |
| **`_claim`** | `infrastructure_assistant` (has `freshness`) → **`incident_explanations`** (no `freshness`) | JI claim shape drift |
| **`_env_int`** | `admin_browser_auth` (raises on bad int) → **`http_security`** (returns default) | Auth/SSO env parsing soft-fail vs hard-fail |
| **`_finite`** | `enrollment_lifecycle` (**bool**) → **`grafana_incident_analytics`** (**float\|None**) | Type/semantics break for enrollment callers |
| **`normalize_mac`** | transports (soft `None`) ↔ classification (strict `ValueError`); **classification** wins last | Network vs inventory MAC handling |

### Intentional overrides (8) — chain tip shadows (divergent by design)

`_ingest`, `alert_evidence`, `device_rpc`, `healing_worker`, `incident_worker`, `incidents_list`, `km_context`, `locate_host`

Active copies come from `resolver.runtime` / v219 wrappers. These match the V2.37 `CHAIN_TIP_SHADOWS` allow-list pattern: **last wins**, workers use heartbeat/reconcile-enhanced loops. Still contribute to “workers degraded” fragility when an embed lands in the wrong order.

---

## Executor

- **68** duplicated names, **all identical-body** tip refreshes (incl. safety shadows with 2–3 copies).
- No `_connect` on executor.
- No divergent incompatible set in Exact/prepared executor.

---

## Globals, aliases, init, dynamic

| Check | Agent | Executor |
|-------|-------|----------|
| `globals()` call sites | **189** (heavy flatten idiom, e.g. hybrid `sqlite_connect`) | present (lower) |
| Module-level HTTP bind | **Yes** — `ThreadingHTTPServer(…).serve_forever()` at column 0 (BUG-V238-PROD-001 import hazard) | N/A |
| Duplicate assignments | Many tip-refresh / constant rebinds — see JSON `namespace_extras` | Yes |
| Decorators | Counted in JSON | Counted in JSON |
| Monkey-patch / `exec` / `sys.modules` hints | Pattern scan in JSON `monkey_patch_hints` | Same |
| Import order rule | Flatten concat; **later embed overwrites** earlier top-level def | Same |

Mutable module globals, defaults on duplicated defs, and alias collisions are fully enumerated in JSON under each artifact’s `namespace_extras`.

---

## Source ↔ artifact mapping

- Exact agent bytes == prepared `app.py` (`b838674e…`).
- Prepared executor == release pin (`8017fc96…`); Exact OCI tar audited here is the **agent** image (layer `app/app.py` only).
- Duplicate definition instances mapped to source modules by exact `ast.unparse` body hash: **~93%** hit rate; ~7% are upgrade-chain splices/seed transforms without a clean package twin.
- `_connect` three-way map is exact to the three resolver modules above.

---

## Classification legend (JSON)

- **`identical`** — multiple defs, same body (tip refresh / double embed)
- **`intentional_override`** — divergent body, on tip-shadow allow-list
- **`incompatible`** — divergent body, not allow-listed (defect)
- **`security-sensitive`** / **`security-sensitive-identical`** — kickoff write-authority / claim / approve set (or `_connect`)

Every duplicated symbol in JSON includes: origins, all definitions + line ranges, AST/semantics pairwise compare, callers, active impl, classification, features, severity.

---

## Remediations

**Not in this worker.** Architecture fix is the sibling hotfix PR after this audit. Do not rebuild Exact / NUC-apply from this report alone.
