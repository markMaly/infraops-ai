# JARVIS 3.0 — Production release authorization runbook

**Repository:** `markMaly/infraops-ai`

**Branch:** `codex/jarvis-r10-remediation`

**PR:** `#56`

**Historical frozen candidate (PR-era, not current HEAD):** `ab35daa31258ce9c3467fb3561f11d2954d57f75`

**Historical Git tree:** `d020f0242d59ef362f051f02d5579f8342e1d49d`

**Status:** NO-GO until independently signed main-push provenance, acceptance and operator authorization are available. This document does not claim current `main`-push evidence before merge. Independent acceptance remains `HOLD`. `production_go=false`.

This runbook records preparation only. It does not create private keys, trust roots, signatures, approval ledgers or deployments. Never execute a deployment command until the explicitly authorized operator step is reached.

## Historical frozen engineering identity

These values describe an earlier frozen PR candidate. They are historical only. After merge, bind provenance, acceptance, approval and deployment to the resulting `main` commit and its verified image. Do not reuse this table as current release evidence.

| Item | Value |
|---|---|
| Source | `ab35daa31258ce9c3467fb3561f11d2954d57f75` |
| Git tree | `d020f0242d59ef362f051f02d5579f8342e1d49d` |
| Tested image | `sha256:505dc377f223b67a8dbb4c2854e5169b64923557170956852517848c03831a69` |
| Docker archive | `infraops-ai-2.38.1-remount.docker.tar.gz` |
| Archive SHA-256 | `81860d531e0a01e49cf0b07a82cd57bb62273a6a149d5425366fba2eefa96de7` |
| Agent SHA-256 | `f97e99c0d582042d8490a6b0ece3711944175a56246ab28459429c4701aeb6c2` |
| Executor SHA-256 | `41ab43728a1a222170da7f6795396531e3652b5c73e9edf9e5ae8940b56f31aa` |
| Frozen Exact image | `sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca` |

## Host responsibilities

- `/opt/infraops-auto` is the deployment/operations checkout. It contains `deploy/install.sh`, `deploy/rollback.sh`, `scripts/deploy.py`, `scripts/nuc_release.py`, `scripts/nuc_install.py`, `scripts/sqlite_backup.py` and the other release tools.
- `/opt/infraops-ai` is the live agent/runtime tree. It contains `app.py`, runtime configuration and normally `/opt/infraops-ai/data/history.db`.
- `/root/infraops-release` is the protected root-owned evidence and authorization directory. It contains trust evidence, `build.json`, `acceptance.json`, `approval.json`, `expected.json`, `ledger.sqlite` and staging copies.
- `/etc/infraops-release/trust-roots.json` is the fixed trust-root path used by `nuc_release.py` and `nuc_install.py`.

## Security roles

Use one protected host and one custodian for each role:

| Role | Responsibility |
|---|---|
| Provenance | Sign build provenance for the exact main workflow and image |
| Acceptance | Independently review the build and acceptance evidence |
| Operator | Sign the one-target, 30-minute software-install approval |

Private keys must remain encrypted, outside the checkout and outside CI. Never commit private keys or PEM text.

## Required trust roots

Generate the public key for each role:

```powershell
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$role = 'provenance' # Change separately to acceptance or operator
$root = 'C:\InfraOps-Release'
New-Item -ItemType Directory -Path $root -Force | Out-Null

$privateKey = Join-Path $root "$role.pem"
$publicKey = Join-Path $root "$role.pub"

if ((Test-Path $privateKey) -or (Test-Path $publicKey)) {
	throw 'Existing role key found; refusing overwrite'
}

openssl genpkey -algorithm ED25519 -aes-256-cbc -out $privateKey
openssl pkey -in $privateKey -pubout -out $publicKey

Get-FileHash $publicKey -Algorithm SHA256
Get-Content $publicKey
```

Transfer only the three public PEM files. Independently compare fingerprints on separate authenticated channels.

On Ubuntu, provision the trust roots with the existing repository tooling:

```bash
set -euo pipefail
umask 077
R=/root/infraops-release
install -d -m700 "$R"

cd /opt/infraops-auto
sha256sum "$R"/{provenance,acceptance,operator}.pub
python3 -B /opt/infraops-auto/scripts/nuc_release.py register "$R" --days 90
```

Type `REGISTER` only after verifying all three fingerprints. The command writes `/etc/infraops-release/trust-roots.json` and requires distinct keys for all roles, bounded validity and `revoked=false` policies.

## Main-bound provenance ordering

The current PR-run evidence is insufficient for production authorization because it is bound to `refs/pull/56/merge`, not `refs/heads/main`.

Required order:

1. Complete independent merge authorization.
2. Merge `PR #56` into `main`; do not use merge or deploy in this runbook until approved.
3. Run a normal `push` workflow for the resulting main commit.
4. Verify all required security, staging, isolation, stability and generated-runtime workflows.
5. Download the exact build archive and evidence from the matching main workflow run.
6. Countersign provenance with the provenance key.
7. Independently review and sign acceptance `PASS`.
8. Complete non-authorizing live-NUC readiness, backup and restore rehearsal. These checks do not require the legacy authorization file and do not admit deployment.
9. Operator signs the 1800-second, one-target approval for the exact NUC, source, tree and image.
10. Prepare or verify the protected authorization ledger, write `expected.json`, and write the short-lived legacy software authorization file.
11. Run the authorized unified preflight. `scripts/production_preflight.py` and `deploy.py --preflight-only` require the legacy authorization file and signers. This step is not a substitute for ledger consumption.
12. Run the actual signed installer, which consumes the ledger exactly once.
13. Run shadow-only deployment verification.
14. Treat physical writes and production registries as a separate future authorization.

Do not supply an ephemeral key or use `HOLD`/`FAIL` acceptance as production evidence.

## Bind the resulting main commit

After merge authorization and before creating provenance, set variables from the resulting main commit and verify that the remote branch has not changed:

```bash
set -euo pipefail
cd /opt/infraops-auto

git fetch --prune origin main
SOURCE="$(git rev-parse origin/main^{commit})"
TREE="$(git rev-parse origin/main^{tree})"
test "$(git ls-remote origin refs/heads/main | cut -f1)" = "$SOURCE"

echo "SOURCE=$SOURCE"
echo "TREE=$TREE"
```

Every provenance, acceptance, approval, archive and deployment check must use these exact `SOURCE` and `TREE` values. The exact immutable container image remains the separately verified tested image ID. Do not reuse the frozen PR SHA or the frozen PR tree as main evidence.

## Verify release provenance

```bash
set -euo pipefail
umask 077

SOURCE='<main commit SHA>'
TREE='<main Git tree SHA>'
IMAGE='sha256:<64-hex-main-image-digest>'
BUNDLE='/root/infraops-release/incoming'

python3 -B /opt/infraops-auto/scripts/trusted_release_provenance.py verify \
  --provenance "$BUNDLE/trusted-release-provenance.json" \
  --acceptance "$BUNDLE/independent-acceptance-evidence.json" \
  --expect-source-sha "$SOURCE" \
  --expect-git-tree-sha "$TREE" \
  --expect-image-id "$IMAGE" \
  --require-ci-identity \
  --require-complete-gates

python3 -B /opt/infraops-auto/scripts/trusted_release_provenance.py verify-sbom \
  --sbom "$BUNDLE/sbom-cyclonedx.json"

cd "$BUNDLE"
sha256sum -c infraops-ai-2.38.1-remount.docker.tar.gz.sha256
gunzip -c infraops-ai-2.38.1-remount.docker.tar.gz | docker load

docker image inspect infraops-ai:2.38.1-remount --format '{{.Id}}'
```

Stop when the image ID, source SHA, tree SHA, archive digest or complete CI matrix differs. No main workflow output may be replaced by locally reconstructed evidence.

## Operator signing

### Provenance custodian

```bash
SOURCE='<main commit SHA>'
TREE='<main Git tree SHA>'
IMAGE='sha256:<64-hex-main-image-digest>'

python3 -B /opt/infraops-auto/scripts/nuc_release.py provenance \
  --directory /root/infraops-release/incoming \
  --roots /etc/infraops-release/trust-roots.json \
  --key /root/infraops-release/provenance.pem \
  --source "$SOURCE" \
  --tree "$TREE" \
  --image "$IMAGE"
```

### Independent acceptance custodian

```bash
SOURCE='<main commit SHA>'
TREE='<main Git tree SHA>'
IMAGE='sha256:<64-hex-main-image-digest>'
REVIEW='<independent change or review reference>'

python3 -B /opt/infraops-auto/scripts/nuc_release.py acceptance \
  --directory /root/infraops-release/incoming \
  --roots /etc/infraops-release/trust-roots.json \
  --key /root/infraops-release/acceptance.pem \
  --source "$SOURCE" \
  --tree "$TREE" \
  --image "$IMAGE" \
  --review "$REVIEW"
```

Expected acceptance fields:

```text
verdict: PASS
deploy_authorized: false
production_go: false
independent_of_build_evidence: true
```

### Operator approval

```bash
SOURCE='<main commit SHA>'
TREE='<main Git tree SHA>'
IMAGE='sha256:<64-hex-main-image-digest>'
TARGET='<exact-NUC-hostname>'

python3 -B /opt/infraops-auto/scripts/nuc_release.py operator \
  --directory /root/infraops-release/incoming \
  --roots /etc/infraops-release/trust-roots.json \
  --key /root/infraops-release/operator.pem \
  --source "$SOURCE" \
  --tree "$TREE" \
  --image "$IMAGE" \
  --target "$TARGET"
```

The provenance command expects `trusted-release-provenance.json` in `--directory` and writes `/root/infraops-release/incoming/build.json`. The acceptance command reads `build.json` and writes `acceptance.json`. The operator command reads `build.json` and `acceptance.json` and writes `approval.json`. These three fixed filenames must be preserved for `nuc_install.py`.

The approval is 1800 seconds and must include `software_install_only`, exact target, exact source, exact tree and exact image.

## Authorization ledger

Create a ledger only on the protected Linux authorization host. It must be outside the repository and live-server data path:

```bash
set -euo pipefail
umask 077
install -d -m700 /root/infraops-release
test ! -e /root/infraops-release/ledger.sqlite

PYTHONPATH=/opt/infraops-auto/scripts python3 -B -c '
from pathlib import Path
from authorization_ledger import AuthorizationLedger
AuthorizationLedger.initialize(Path("/root/infraops-release/ledger.sqlite"))
'
```

The ledger is evidence of a consumed approval pair. It grants no authority and must never be deleted or recreated. Initialize it in `/root/infraops-release/ledger.sqlite` because that is the fixed path read by `nuc_install.prepare()`.

## Authorization consumption boundary

Do not use `scripts/deploy_authorization.py check` as a pre-approval or preflight step. Standalone `authorize()` is deliberately non-consumptive and does not authorize a detached installer.

The only supported ledger-consuming entrypoint is `nuc_install.prepare()`, called by `scripts/deploy.py` after the unified preflight and signed Git checks during `deploy/install.sh`. It verifies `/root/infraops-release/build.json`, `acceptance.json`, `approval.json`, `expected.json`, the protected archive, workflow attestation and ledger, then consumes the approval/evidence pair exactly once immediately before protected image import.

A replay or second installer attempt must stop with `authorization_already_consumed`.

No separate `deploy-authorization.json` output is an installer authority. The actual authority is the in-process verification and ledger consumption in `nuc_install.prepare()`.

## Non-authorizing NUC readiness and backup before operator approval

Complete observation-only readiness, backup and restore rehearsal on the production NUC before issuing the 1800-second operator approval.

These steps do **not** admit deployment. Do not run `scripts/production_preflight.py` or `deploy.py --preflight-only` here: both require `/root/infraops-release-authorization.json`, and that file must not exist yet.

Perform these steps only from `/opt/infraops-auto`:

```bash
set -euo pipefail
cd /opt/infraops-auto

git status --porcelain
test -z "$(git status --porcelain)"
test "$(git rev-parse HEAD)" = "$SOURCE"
test "$(git rev-parse 'HEAD^{tree}')" = "$TREE"

hostname
systemctl is-active infraops-executor-v24.service || true
systemctl is-active infraops-auto-deploy.timer || true
systemctl stop infraops-auto-deploy.timer
systemctl stop infraops-auto-deploy.service || true

python3 -B /opt/infraops-auto/scripts/nuc_readiness.py preflight
python3 -B /opt/infraops-auto/scripts/nuc_readiness.py live
```

Stop on any missing service, unknown Emergency Stop, changed hostname, source drift or readiness FAIL.

Before issuing the operator approval, create an independent backup of `/opt/infraops-ai/data/history.db` and all enrolled SQLite databases. Verify the backup SHA-256 and rehearse restoration into a private directory outside `/opt/infraops-ai` and `/var/lib/infraops-deploy` live paths.

## Backup and restore rehearsal

```bash
set -euo pipefail
cd /opt/infraops-auto
install -d -m700 /var/lib/infraops-checks
DB=/opt/infraops-ai/data/history.db
B=/var/lib/infraops-checks/backup-$(date -u +%Y%m%dT%H%M%SZ).sqlite

python3 -B /opt/infraops-auto/scripts/sqlite_backup.py "$DB" "$B"
read -rp 'Enter retained backup SHA256: ' SUM
python3 -B /opt/infraops-auto/scripts/sqlite_backup.py "$B" --verify-sha256 "$SUM"
python3 -B /opt/infraops-auto/scripts/sqlite_recovery_prepare.py "$B" "$B.rehearsal" --sha256 "$SUM"

python3 -B /opt/infraops-auto/scripts/restore_rehearsal.py \
  /var/lib/infraops-deploy/backups/<BACKUP_ID> \
  /root/infraops-release/rehearsal-<BACKUP_ID> \
  --manifest-sha256 '<deployment-manifest-SHA256>' \
  --agent-database database-0.sqlite
```

Stop on database busy state, checksum mismatch, missing tables, `integrity_check` failure, schema incompatibility, missing incident history or a service-start attempt.

## Authorized preflight and deployment

Write `expected.json` and the short-lived legacy software authorization file only after backup/rehearsal, independent acceptance `PASS` and the 1800-second operator approval. Then run the authorized unified preflight. `production_preflight.py` fails closed with `authorization_missing` when that file is absent. Never skip or weaken this admission gate.

Write `/root/infraops-release/expected.json` exactly once with the approved source, tree, image and NUC target:

```bash
TARGET="$(hostname)"
python3 -B - "$SOURCE" "$TREE" "$IMAGE" "$TARGET" <<'PY'
import json
import sys
from pathlib import Path
payload = {
    "source_sha": sys.argv[1],
    "git_tree_sha": sys.argv[2],
    "image_id": sys.argv[3],
    "target": sys.argv[4],
}
path = Path("/root/infraops-release/expected.json")
if path.exists() or path.is_symlink():
    raise SystemExit("expected.json already exists; refusing replay")
with path.open("x", encoding="utf-8") as stream:
    json.dump(payload, stream, indent=2)
PY
chmod 600 /root/infraops-release/expected.json
```

Then write the short-lived legacy software authorization file:

```bash
python3 -B /opt/infraops-auto/scripts/release_authorization.py write \
  --path /root/infraops-release-authorization.json \
  --commit "$SOURCE" \
  --operator "operator@$(hostname)" \
  --scope software_install_only
```

Run the authorized unified preflight only after the authorization file, signers and production config exist:

```bash
python3 -B /opt/infraops-auto/scripts/deploy.py \
  --repo /opt/infraops-auto \
  --config /root/infraops-deploy.json \
  --ref "$SOURCE" \
  --authorization /root/infraops-release-authorization.json \
  --signers /etc/infraops-allowed-signers \
  --production-config /root/infraops-production.config.json \
  --discover \
  --preflight-only
```

Stop unless the unified preflight decision is an admitted software-only result with no errors. Then execute the actual installer:

```bash
set -euo pipefail
export INFRAOPS_ALLOW_PRODUCTION_DEPLOY=1
export INFRAOPS_REQUIRE_INTERACTIVE_CONFIRM=1
bash /opt/infraops-auto/deploy/install.sh "$SOURCE"
```

Expected: software install only, shadow mode, physical writes disabled and the candidate image exact-match. The installer still consumes the ledger exactly once in `nuc_install.prepare()`.

## Rollback

Before rollback, confirm Emergency Stop remains engaged.

```bash
python3 -B /opt/infraops-auto/scripts/restore_rehearsal.py \
  /var/lib/infraops-deploy/backups/<BACKUP_ID> \
  /root/infraops-release/rehearsal-<BACKUP_ID> \
  --manifest-sha256 '<deployment-manifest-SHA256>' \
  --agent-database database-0.sqlite

bash /opt/infraops-auto/deploy/rollback.sh '<BACKUP_ID>' '<deployment-manifest-SHA256>'
```

Rollback is mandatory for startup failure, image drift, database incompatibility, unexpected Emergency Stop change, inaccessible ready endpoint or uncertain external ledger state.

Rollback leaves services stopped and requires manual reconciliation. Never replay historical operations or clear Emergency Stop automatically.

## Shadow-only smoke tests

```bash
curl -fsS --max-time 10 http://127.0.0.1:8090/health
curl -fsS --max-time 10 http://127.0.0.1:8090/ready
curl -fsS --max-time 10 http://127.0.0.1:8090/auth/session
curl -fsS --max-time 10 http://127.0.0.1:8090/metrics/workers
curl -fsS --max-time 10 http://127.0.0.1:8090/health/inventory

python3 -B /opt/infraops-auto/scripts/nuc_readiness.py preflight
python3 -B /opt/infraops-auto/scripts/nuc_readiness.py live

docker ps --format '{{.Names}} {{.Image}}'
docker inspect infraops-ai-agent-1 --format '{{.Config.User}} {{.Id}}' 2>/dev/null || true
```

Feature smoke coverage must include:

- Hybrid AI privacy, routing, budget and emergency-stop denial.
- Deployment-bound model registry and live Ollama digest checks where Ollama is used.
- Security Center authentication and authorization.
- Read-only network and Smart Home discovery.
- Digital Twin simulation only.
- Self-Healing verified lifecycle with no unsolicited physical writes.
- Disaster Recovery backup, restore rehearsal and rollback evidence.
- Infrastructure adapters with no unenrolled mutations.
- Premium UI authenticated workflows.
- Prometheus, Grafana and Loki continuity.

## Explicit operator approvals required

The operator must separately approve:

1. Merge of `PR #56` and creation of a main-push release workflow.
2. Generation and enrollment of the three trust-root keys.
3. Independent acceptance `PASS`.
4. Operator 30-minute software-install approval.
5. One-time authorization-ledger consumption.
6. Shadow-only NUC deployment.
7. Any later physical-write, upgrade or registry activation.

No merge, key enrollment, acceptance signature, deployment authorization or deployment should occur until the corresponding approval is given.

## Remaining blockers

- The current trust-root file is empty.
- Current PR evidence is not main-push bound. Historical frozen-candidate identities above are not current `main` evidence.
- Independent acceptance is currently `HOLD` with an ephemeral CI acceptance key.
- No real provenance/acceptance/operator keys are enrolled.
- No protected authorization ledger or signed operator approval exists.
- No live NUC backup, restore, migration or smoke evidence exists.
- Physical-write deployment remains blocked.
