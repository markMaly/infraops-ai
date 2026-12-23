# JARVIS advisory mode on the package runtime

This is a staging procedure. Keep production_go=false. The legacy python app.py
entry point does not activate this composition. Verify the package image starts
python -m resolver.bootstrap.agent_main and record the commit and immutable
image digest. Do not mount production data or a Docker socket for this test.

## Offline check

Use an already imported candidate pinned by image ID. Run on a disposable host.

```sh
docker run --rm --pull=never --network none --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777 \
  --user 10001:10001 --entrypoint python "${IMAGE_ID:?set the verified image ID}" \
  -B -m scripts.check_jarvis_runtime
```

Expect memory_readback and enrolled_dependency_simulated to be true and
production_go false. This checks two application initializations in one process
with temporary databases. It does not test a host reboot or live devices.

## Staging configuration

Use a dedicated persistent volume writable by the runtime user (10001:10001).
Keep SQLite files and sidecars separate from history.db and production data.
Apply these example settings to the staging agent only, retaining the existing
authentication, trusted hosts and sandbox. Confirm effective Compose settings.

```dotenv
INFRAOPS_JARVIS_READ_ONLY=1
INFRAOPS_OPERATING_MODE=shadow
INFRAOPS_ALLOW_PHYSICAL_WRITES=0
INFRAOPS_EVENT_BUS_DB=/data/advisory/events.db
INFRAOPS_TWIN_MEMORY_DB=/data/advisory/memory.db
INFRAOPS_DEPENDENCIES={"technitium_dns":["mikrotik_ccr2004"]}
```

The dependency example declares child to parents. Replace it with verified
inventory or use {}. Enrolled edges support simulation only. Read-only refers
to infrastructure actions. The application still writes local SQLite state.

With an authenticated settings administrator and the existing origin controls,
check GET /v1/jarvis/features, /api/digital-twin/graph and
/api/digital-twin/predictive/readiness. Expect 403 without the required role
and 503 for an unbound advisory service with an authorized request.
Check dry_run_only, physical_writes=false and production_go=false. Verify
persistence across a real staging container recreation. Check the original
14 acceptance scenarios separately. A healthy local audit chain does not
prove external anchoring, live ingestion, AI provider execution or recovery.

## Before any production change

Verify auto-deploy behavior before merging. Require independent review of the
exact commit, complete CI, trusted release provenance, approved manifest and
digest, tested backups and a rollback rehearsal. Confirm live telemetry and
device identity separately under read-only access. Require explicit operator
approval before deployment. Keep physical automation disabled.

To revert in staging, unset INFRAOPS_JARVIS_READ_ONLY, restore the previous
pinned image and configuration, and recreate the staging agent. Preserve the
databases. If schema rollback is needed, restore consistent backups offline
and verify event delivery and history before resuming.

## Full HTTP startup checks

The generated HTTP runtime also reads OPENAI_MODEL and /run/secrets/openai
at import time. Use a dummy model and an inert fixture mounted read-only in
isolated testing. Keep provider egress blocked. Preserve the existing Access
configuration and administrator session controls. A production-mode process
without the required Access configuration should deny requests.

For each staging startup require one startup_reconciliation ok result
before accepting the health checks. If the result is rejected, missing or
failed, stop the rollout. Verify SQLite ownership, sidecar permissions and
the state of both recovery_execution_claims and recovery_execution_journal.
Preserve existing data and investigate missing execution history before
proceeding. Never run the disposable fixture builder on an operator database.
