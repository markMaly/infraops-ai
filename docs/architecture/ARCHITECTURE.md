# InfraOps AI architecture

This document is the authoritative source for current architecture governance.
Historical phase, release and consolidation documents describe their own scope;
they do not override the rules here or authorize production release.

## Repository and ownership

`resolver/domain`, `resolver/application`, `resolver/infrastructure`,
`resolver/presentation` and `resolver/bootstrap` contain the established clean
architecture packages. `resolver/architecture` and top-level `resolver` modules
also contain legacy responsibilities; their location alone does not establish a
clean dependency direction. `source` hosts the agent, `upgrades` and `scripts`
build and validate release artifacts, `tests` covers behavior and architecture,
`ui` provides the administration interface, and `deploy`, `staging`,
`monitoring` and `dashboards` contain operational integration. The `lab`
directory is for isolated exercises, not production authorization.

## Rules for changes

- Keep domain rules and contracts independent of concrete infrastructure, HTTP,
  storage and presentation. Application use cases depend on domain and ports;
  infrastructure implements ports, presentation maps requests and responses,
  and bootstrap constructs and connects concrete dependencies.
- Reuse the established registry, routing, budget ledger, event bus and durable
  execution contracts. Do not introduce parallel authoritative components.
- Provider HTTP is implemented in `resolver/infrastructure/transports/provider_http.py`;
  its shared response and failure contracts live in `resolver/domain/contracts/provider_inference.py`.
  `resolver/architecture/provider_transports.py` is an explicit compatibility
  facade, removable only after supported external consumers migrate. Generated
  runtimes embed the contract before the concrete transport.
- Name Python modules and packages with `snake_case`, classes with `PascalCase`,
  functions and methods with `snake_case`, and constants with `UPPER_SNAKE_CASE`.
  Production names describe responsibilities, not audit rounds, findings,
  remediation waves, temporary fixes or arbitrary replacement versions.
  Established migration, protocol, compatibility and release artifact versions
  are permitted when required by their contracts. The CI architecture gate
  checks selected remediation-style module and package names under `resolver`,
  `source`, `scripts` and `tests`, including abbreviated round/finding identifiers and
  workaround names, and checks Python snake_case in those directories. Existing
  history-based test module names are enumerated as exact migration-debt paths in
  `LEGACY_TEST_MODULES` in `scripts/architecture_boundaries.py`; remove each entry
  when its consumers are migrated. New tests are not permitted to use those names.
  The exact production and operational exceptions are
  `resolver/bootstrap/phase2_wiring.py`, `scripts/aud_r2_02_production_image_scan.py`,
  `scripts/aud_r4_02_image_evidence_integrity.py`,
  `scripts/aud_r4_08_prod_staging_accept.py`, `scripts/p2h_prod_candidate_smoke.py`,
  `scripts/stage-watchdog.py` and `source/infraops-executor-v24.py`: these existing
  release or operational entrypoints require consumer-aware migration or historical
  compatibility. They are not precedents for new modules. The gate is not a complete
  semantic naming validator.
- Preserve transaction boundaries, atomic outbox publication, durable execution
  fencing, idempotency and recovery. Do not replace durable state with in-memory
  flags or assume a transaction can revoke an already transmitted request.
- For moves or consolidation, identify importers, generated runtime inputs,
  packaging, deployment, tests and documentation before migrating consumers.
  Retain compatibility only when required and document its removal criteria.
- Generated artifacts derive from source modules and the supported upgrade
  chain. Do not manually patch artifacts or bypass artifact identity, frozen
  release evidence, signing or provenance checks.
- Test behavior, failure cases and generated-runtime parity. Extend existing
  architecture checks rather than creating a parallel enforcement system;
  document narrowly scoped exceptions and their removal conditions.
- Unix peer authorization depends on Linux `SO_PEERCRED`; simulated UID policy
  tests are cross-platform, but the real socket credential test requires Linux.
  The Unix socket mode-bit test also requires POSIX; Windows results do not prove
  equivalent ACL protection. The Ubuntu Resolver tests job discovers both alongside
  the full test suite. A Windows result does not establish Linux peer-credential enforcement. The
  network mutation-interception and WAN controller import tests also require the
  POSIX `fcntl` WAN helper; they are skipped on Windows and executed by the
  Ubuntu Resolver discovery job. Other WAN observation imports run on Windows.
  Generated-runtime and worker recovery tests that exercise POSIX UID and mode
  trust run on Linux, not Windows; other generated-runtime checks remain portable.
  Mixed Docker/systemd deployment tests that exercise Unix paths, process ownership
  or POSIX lifecycle commands also run in the Ubuntu Resolver discovery job.
  Process identity tests exercise real POSIX-style artifact paths and proc symlinks
  there; Windows tests simulate artifact reads for the identity policy and do not
  establish equivalent filesystem or process identity guarantees. Deployment
  symlink and active apply-lock tests require Linux boot ID and filesystem semantics
  and run in the same Ubuntu discovery job, not on Windows. The incident-memory
  reuse and verified finalization tests simulate their POSIX database trust guard
  during Windows schema setup; their Linux setup exercises the real guard.

Existing violations and exceptions are migration debt, not precedents for new
code. In particular, `scripts/architecture_boundaries.py` enforces only the
boundaries and exceptions it explicitly implements; passing it does not prove
that all legacy modules follow these rules. Existing test module naming exceptions
remain explicit migration debt, not approval of their names. See
`MODULE_CONSOLIDATION.md` for historical moves and known deferred splits.

## Verified structural debt (partial inventory)

This inventory records confirmed examples, not a repository-wide clearance.
Destinations are proposed, not completed moves; migrate and verify every consumer
before removing an old path. Top-level trees examined at local `main` `cd2b3cd`,
RC integration `02864be`, and remediation `499fdc1` have the same major roots,
except `lab` is present in the latter two; this comparison does not imply their
contents or behavior are equivalent.

| Existing path | Responsibility and concern | Proposed destination | Known consumers |
|---|---|---|---|
| `resolver/bootstrap/phase2_wiring.py` | Event bus, recovery and runtime composition; phase-based name | Semantic bootstrap name reflecting its composed services | `bootstrap/wiring.py`, `bootstrap/integrated_e2e.py`, EDA and disaster recovery tests; `composed_via` is an observed output contract |
| `resolver/runtime.py` | Embedded incident orchestration and AI dispatch share a legacy host-global namespace; not independently importable as a package module | Incremental extraction into existing application and infrastructure boundaries | `upgrades/upgrade-infraops-v235.py` flattens it; runtime, upgrade and generated-artifact tests execute it |
| `resolver/application/orchestration/composition.py` | `load_seam` expects to import the legacy runtime, whose standalone import currently fails on missing host globals | Connect a supported package host through existing composition boundaries after its dependencies are explicit | Architecture seam tests; no production call site for `load_seam` identified in the inspected Python sources |
| `resolver/runtime_slices/` | V2.39 design metadata stubs, not extracted runtime implementations | Retain as documented design contracts until their consumers are migrated or the contract is retired | `runtime_decomposition.py` and V2.39 decomposition tests |

The V2.32 upgrade embeds its provider configuration, transports, registry and
cloud privacy dependencies inside the resolver block in a fixed order. The V2.35
upgrade replaces that block with its own flattened bundle; generated runtime
continues to derive from the shared source modules. Embedding these components
does not establish trusted registry provenance or release authorization.

Additional declared dependency exceptions, including legacy cycle and application
to transport edges, live in `resolver/architecture/layers.py`. They need
consumer-aware migration; the current gate deliberately does not establish that
legacy dependencies are clean. Historical compatibility aliases and prior
removals are inventoried in `MODULE_CONSOLIDATION.md`.

## Layers

| Layer | Responsibility | Primary locations |
|-------|----------------|-------------------|
| Domain | Incident lifecycle rules, safety policy, freeze | `resolver/architecture/*`, `operating_modes`, `root_cause`, `incident_*` |
| Application | Orchestration of recovery steps | `remediation_lifecycle`, `worker_adapters`, `technitium_recovery`, `execution_admission` |
| Device adapters | Capability discovery + fenced mutations | `production_device_adapters`, `production_adapter_runtime`, `architecture/device_catalog` |
| Persistence | Durable ledgers / reservations | `software_recovery_ledger`, `recovery_orchestration` |
| Configuration | Operator overlay + startup validation | `operator_config`, `architecture/config_startup` |
| Observability | Metrics / readiness | `readiness_observability` |
| API / presentation | Staging agent + UI overlays | `staging/`, operator config API |
| Tests | Hermetic regression | `tests/` |

Domain/application modules must not import HTTP frameworks or cloud SDKs listed in `FORBIDDEN_DOMAIN_IMPORTS`.

## Canonical module locations

| Short alias | Implementation |
|-------------|----------------|
| `resolver.dns_transport` | `infrastructure/transports/dns_peer.py` |
| `resolver.runtime_acceptance` | `application/acceptance/software_acceptance.py` |
| `resolver.runtime_integration` | `application/orchestration/runtime_integration.py` |
| `resolver.worker_adapters` | `application/workers/continuous_adapters.py` |
| `resolver.technitium_recovery` | `technitium_autonomous_recovery.py` (short alias) |

Smart-home and incident composition now lives in `bootstrap/smart_home_incident_wiring.py`;
the use cases live in `application/use_cases/smart_home_observe.py` and
`application/use_cases/incident_intelligence.py`. Their former `phase9_*` module
paths were internal repository imports, with no published import contract found;
no aliases remain. Deploy package and consumers together. The `/v1/phase9/*`
HTTP routes, existing class and builder names, and persisted event `source`
values remain unchanged. The package-remount build copies the resolver tree;
these three modules are not inputs to the flattened upgrade module lists.

Phase-named production modules (`phase23_*`, `phase24_*`, `phase29_*`) have been **removed** from `resolver/`.

## Remediation lifecycle (15 steps)

See `resolver/architecture/remediation_lifecycle.py`. Safety gates include emergency stop, enrollment, admission fence, independent probe, Mode policy, durable SQLite. No parallel engine.

## Production freeze

Enforced by `architecture/production_freeze.py` and CI `scripts/architecture_boundaries.py`:

- No merge to main from this workstream
- No NUC deploy
- No physical device writes
- `PRODUCTION_*` registries empty
- Synthetic evidence ≠ production evidence

## Event bus lease renewal

Durable outbox and consumer-claim ownership is stored as wall-clock
`lease_expires_at` values so another process or a restarted worker can recover
after expiry. In-process renewal waits use a monotonic clock and are never
persisted. Renewal runs on a worker that is independent of handler execution,
starts before the handler, and refreshes the consumer claim and outbox lease in
one SQLite writer transaction so the two leases cannot diverge. The wait between
renewals tracks the configured lease, keeps a margin before expiry, and accounts
for scheduling delay and SQLite writer latency without busy polling. Claimed
batch rows that are not yet dispatching stay leased until their turn. An expired
claim is never revived; a failed renew fails closed, does not acknowledge, and
leaves the delivery retryable. Delivery remains at-least-once with durable
receipts and idempotent consumers.

## EDA policy revocation

Policy revocation linearizes when the durable `policy_generation` increment commits
under SQLite `BEGIN IMMEDIATE`. Protected consumer effects acquire the same writer
lock, validate the generation before and after the effect, finalize receipts in that
transaction, and commit atomically. If the protected transaction acquired the lock
first, it commits before revocation can linearize; if revocation commits first, the
protected transaction observes the new generation and rolls back. A missing or
malformed generation fails closed, including on restart. Revocation cannot undo a
committed transaction or an external request already transmitted; external operations
require their own durable intent, idempotency and reconciliation controls.

## AI seams

`architecture/ai_providers.py` defines local/cloud/null providers. Recommendations always require deterministic safety validation. Synthetic evidence cannot be treated as production.

Provider discovery reports a complete model snapshot for each provider it
returns. Refresh replaces that provider's earlier observation atomically; a
duplicate provider, invalid observation time, or observation no newer than the
stored one fails. Its append-only history records provider-scoped model-name
claims and explicit deployment IDs. Discovery metadata and legacy model-provider
evidence are claims only: they are preserved for audit and never establish model
artifact identity or inference authority. Legacy model-wide acceptance is likewise
not migrated into trusted deployment acceptance. The legacy model catalog remains
globally keyed by model name and rejects a different artifact under that name.
New deployment-scoped catalog and capability records bind model name and artifact
to provider, provider kind, backend, endpoint, and deployment ID, allowing the same
name to coexist with different artifacts on distinct observed deployments. These
records are created only by explicit registration or by a fresh verified promotion;
legacy catalog rows are copied into a scope only after current benchmark, endpoint,
provider-observation, and live artifact checks pass. Existing deployment-acceptance
records are preserved but are not attached to the new catalog by migration; they
require fresh scoped registration/revalidation before inference eligibility. Scope-
specific quarantine and retirement are independent, and scoped lifecycle changes do
not alter another provider's same-name model.

Verified inference acceptance is currently supported only for configured local
Ollama deployments. Promotion and rollback require separate non-empty stable
`provider_id` and `deployment_id` values, an exact active local provider-registry
observation, an exact configured endpoint matching the HTTPS identity origin, and
a successful server-side Ollama manifest lookup whose digest matches the immutable
registered artifact digest. A fresh benchmark is also required. Acceptance requires
the built-in model-claim-validating transport, the same HTTPS origin for inference
and manifest verification, and matching manifest digests before and after evaluation;
injected readers and unverified benchmark records cannot authorize selection. A
detected change prevents benchmark persistence. These before/after probes cannot
detect a tag swapped and restored between probes during benchmarking or inference. Settings, legacy acceptance
audit records, deployment-bound acceptance and append-only acceptance history are
committed in one transaction after network verification completes; no database
transaction is held across HTTP. Eligibility rechecks model state,
artifact digest, provider ID and kind, backend, endpoint, deployment ID, and fresh
acceptance/observation timestamps. Changing any identity dimension prevents reuse.
The Ollama runtime checks the manifest immediately before dispatch and again after
response; a changed digest rejects the response. It also rejects a normalized response
whose claimed model name differs from the dispatched name. Ollama inference still
addresses a mutable model name and reports that name rather than an immutable artifact
digest, so these checks cannot detect an artifact swapped and restored during one
request. The response is not cryptographically bound to the accepted artifact;
deployments that require that guarantee must not treat Ollama name-based dispatch as
artifact-bound inference. The generated release runtime is flattened from the same
resolver module and has package/generated regression coverage for scoped identity,
lifecycle, migration, and acceptance.

Other local provider kinds and all cloud providers remain fail-closed for registry
inference. Cloud identity evidence is not assigned a fabricated artifact digest;
cloud paid inference remains blocked until verified provider-specific tariffs are
available. Provider-reported model names must exactly match the requested model or
an explicit provider alias; unexpected claims are rejected. An OpenAI credential or
a model-name claim does not make cloud-only AI ready. Production readiness must
report these provider limitations rather than infer deployment acceptance from a tag.

New synthetic benchmarks explicitly mark endpoint identity as unverified; they
cannot prove the network peer, deployment, artifact, or benchmark execution by an
injected reader. The built-in benchmark transport requires an exact response model
claim before scoring its output; missing or mismatched claims fail the case.
Historical benchmark rows do not gain verified identity through migration. Inference
transport responses validate a provider-reported model or Gemini `modelVersion`
against the requested model or explicit alias; an omitted claim remains unknown
rather than being copied from the request. Registry identity keeps `provider_id`,
`provider_kind`, endpoint, deployment ID, model identity, and artifact identity
separate. The Ollama manifest request is performed before the acceptance
transaction, and duplicate JSON keys or failed responses are rejected.

Local inference defaults to loopback destinations only. Non-loopback private
inference servers require `INFRAOPS_AI_LOCAL_TRUSTED_ENDPOINTS` as a JSON object
mapping the exact configured endpoint URL to its approved IP address list, for
example `{"https://ollama.internal:11434/v1":["10.20.0.8","fd12:3456::8"]}`.
Every DNS answer must match that pinned address set; requests connect to a resolved
approved address while retaining the original HTTP Host and TLS server identity.
Unlisted hosts, public or link-local addresses, changed DNS identity and redirects
are rejected. Injected openers are trusted composition adapters and must explicitly
set `supports_no_redirects=True`; non-loopback endpoints additionally require
`supports_pinned_local_endpoints=True`. A reported final URL mismatch is rejected.

The training export uses a temporary file and atomic, non-overwriting publication.
On POSIX, the export is tested for owner-only `0600` permissions in the mandatory
Linux suite. Windows mode bits do not describe access-control lists; Windows export
ACL privacy has not been verified and must not be inferred from this POSIX test.
The resolver inbox currently requires POSIX `O_NOFOLLOW` and `O_NONBLOCK`; on hosts
without them, valid input is quarantined rather than ingested. Windows tests verify
that fail-closed behavior, but Windows incident intake is not production-ready.
Tests requiring real secure inbox processing or POSIX FIFOs run in the mandatory
Ubuntu Resolver CI; Windows symlink coverage requires OS permission to create links.

The `ai_cost` ledger includes every unresolved reservation in both current daily
and monthly budget exposure, including reservations from earlier periods. Cloud
resolver reservations estimate the privacy-projected prompt sent to the provider;
the prompt itself is not stored in the ledger. The source application defines an
OpenAI-only, versioned tariff catalog and records the official pricing source. New
keyed and unkeyed source reservations persist the provider, version, model, rates and
source in a snapshot; settlement validates that snapshot against the retained catalog
rather than the currently active rate. Catalog changes must add a new version and
retain old entries. Anthropic and Gemini remain fail-closed. This source change does
not independently verify actual billing tier or account for all possible premiums:
resolver OpenAI requests select the default service tier assumed by the catalog, and
an explicitly reported different tier is rejected while retaining exposure. An omitted
tier is not evidence that actual billing was verified. Historical reservations without
a tariff snapshot cannot be settled automatically and retain their exposure. The
currently generated V2.38 release runtime still uses legacy unversioned settlement;
a forward upgrade is required before this source behavior can be treated as deployed.

Resolver cloud calls require a reservation keyed by incident ID, generation and stage.
The key is stored atomically in the existing ledger and remains claimed even after
settlement; replays, concurrent calls, and subsequent attempts in the same episode
stage are blocked. This conservative policy can prevent legitimate repeated planning
within an episode. Legacy reservations in the same session cannot be attributed safely
and block new keyed calls. Hosts with only the old reservation contract fail closed;
upgrades must quiesce older processes before admitting work. The separate legacy chat
path is not covered by this resolver operation claim. This byte-based estimate is
not a provider-guaranteed token or cost upper bound. The budget response reports
carried exposure and the oldest 50 unresolved reservations, with the total count
and truncation status; historical measured usage remains attributed to its original
period. Keyed resolver reservations record `reserved`, `started`, or
`not_dispatched` before external HTTP. A returned response without usage advances
`started` to `completed_unknown` while retaining the full reservation; a crash before
that update remains ambiguous. Keyed settlement requires `started` or
`completed_unknown`; missing or non-dispatch evidence cannot erase exposure. Legacy
unkeyed reservations created before snapshot migration fail closed in the source
application; the generated V2.38 runtime retains its historical behavior. A started
request is treated as potentially billed even if the process fails before sending it.
The bounded unresolved inventory reports the persisted dispatch state; legacy rows
report null because they have no reliable dispatch state. Operators can POST to
`/budget` with the existing integration-admin bearer token, an allowed Host and
Origin, `Content-Type: application/json`, and JSON fields `action`
(`release_proven_not_dispatched`), `id`, and `reason` (1-500 printable characters; do
not include secrets). Generated runtimes also enforce their existing administrator
and request-framing gates. The ledger atomically releases only a keyed reservation
still in `reserved` or `not_dispatched` dispatch state, fences any competing start,
and records the decision, reason, prior state, released estimate, model and
authenticated `integration_admin` role. Earlier audit rows lack the released estimate
and model; they are not backfilled. The shared token does not identify an individual
operator. Repeating the same decision is idempotent; a different reason conflicts.
The same authenticated POST with only `{"action":"reconciliation_history"}` returns
the newest 50 audit decisions, total count and truncation flag. Started, legacy and
unknown cases remain reserved; no operation claim is removed and no request is
retried. Usage reconciliation, individual operator attribution and disaster-recovery
fencing remain required.

V2.38 first wave (Hybrid AI Engine, Intelligent Discovery, Command Center, Infrastructure Assistant) is documented in `docs/architecture/v238-intelligent-infrastructure.md`.

The operations workspace is documented in `docs/architecture/operations-workspace.md`. It reuses the existing event contracts, Jira client, dependency graph, adaptive recovery memory, and administrator authorization gate.
