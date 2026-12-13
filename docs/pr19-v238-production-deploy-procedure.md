# PR #19 — V2.38 production deploy procedure (preparation)

**Timezone:** Europe/Bratislava · **2026-12-13 ~20:56 CET**  
**Repo:** `markMaly/infraops-ai` · **Release PR:** [#19](https://github.com/markMaly/infraops-ai/pull/19) (`feature/jarvis-next-generation`)  
**Operator authorized:** **PREPARATION only** — not execute. This file does **not** authorize `--apply`, merge, freeze lift, NUC start, live Cloudflare mutation, or physical writes.

**72h pre-production soak:** **NOT PASSED** (not executed). M6.9 `extended` skip / 3600 s **≠** 72h. Recorded exception (not in effect until you sign §0): 72h observation is **post-deployment** on Exact `f98a2ed9…` only.

**V2.39:** independent [#23](https://github.com/markMaly/infraops-ai/pull/23) (`feature/jarvis-v239-autonomous-intelligence`). **Do not merge #23. Do not cherry-pick #23 into #19. Do not auto-deploy #23.**

Store mirror: `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/docs/pr19-v238-production-deploy-procedure.md`

---

## Pins (do not substitute)

```bash
# Docs parent at publication. After this file lands, CANDIDATE = new #19 HEAD (docs-only).
# Exact image NEVER follows CANDIDATE. Exact bind stays 9551a72.
export DOCS_PARENT=6ffdac695505e4e716882f2d852bfe9bd4fcbba8
export CANDIDATE="$(git -C "${REPO:-/opt/infraops-auto}" rev-parse --verify HEAD^{commit})"
export EXACT_BIND=9551a72a30eaca068c5c022e2aadd5494c2fb5aa
export SOFTWARE_PIN=377bf65d4831955ccf560361fea3374192c7c133
export CHECKSUM_PIN=5faddb6758d20ffb78a6a7caa854656e93b5ee93
export EXACT_IMAGE=sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca
export TAR_SHA=9950e9fc45691add0552ea1119c4873f70d9537ccc93e787d74bb0641d53e2be
export AGENT_SHA=b838674e5111924ab5410c0714eee25f1b9e6231a1be415108ff5cdc6150ba0a
export EXECUTOR_SHA=8017fc967584363888fef3deb82e5b8a883e4d79ff847c0820a8c5fb97ef7405
export SBOM_SHA=6116da2ad7a6229e9d988f07824e74d6815a99ce53e248a88b997b331c4a9e44
export CI_REBUILD=sha256:02dae7000381c10fd2f11f7b5a67e65c3201e36aa46386bec8516823196c17f9
export FORBID_PR23=b6949566332ca4df4ba18aa13d2f9ae8c23958a7
export IMAGE_TAG=infraops-ai-agent:aud-r3-04-377bf65
export DURATION=259200
export REPO=/opt/infraops-auto
export CONFIG=/root/infraops-deploy.json
export AUTH=/root/infraops-release-authorization.json
export SIGNERS=/etc/infraops-allowed-signers
export PROD_CFG=/root/infraops-production.config.json
export PRESERVE=/var/lib/infraops-deploy/preserve-pre-v238
export HOST=192.168.7.25
```

| Role | Value |
|------|--------|
| Exact promote Id | `sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca` |
| Exact tar | `infraops-f98a2ed9.tar.gz` · SHA-256 `9950e9fc45691add0552ea1119c4873f70d9537ccc93e787d74bb0641d53e2be` · prerelease [`evidence-exact-f98a2ed9`](https://github.com/markMaly/infraops-ai/releases/tag/evidence-exact-f98a2ed9) (**not** a product release) |
| Forbidden image | CI rebuild `sha256:02dae7000381c10fd2f11f7b5a67e65c3201e36aa46386bec8516823196c17f9` |
| Forbidden git | PR **#23** HEAD `b6949566332ca4df4ba18aa13d2f9ae8c23958a7` · branch `feature/jarvis-v239-autonomous-intelligence` · any `origin/main` merge of #23 |
| INVALID Exact Ids | `9c57eb69…` · `b9433d94…` · `5347626e…` · `0c319f78…` |
| Fetch | **#19 only** — never `origin/main` for V2.38 Exact |

Preserve Exact. **No rebuild.** If `docker build` / `prepare_agent` Id ≠ `$EXACT_IMAGE` → **abort**. Never start `$CI_REBUILD`. Never `docker pull :latest`.

---

## Guard — V2.38 auto-deploy must not pick PR #23 or `02dae700`

`scripts/auto_deploy.py` fetches **`origin/main`** and deploys that SHA if authorization matches. That is **wrong** for Exact V2.38 (Exact lives on **#19**, not `main`). PR #23 is V2.39 stacked on #19.

**Keep all of these true until a later execute authorization:**

```bash
# 1) Timer/service must not run
systemctl is-enabled infraops-auto-deploy.timer 2>/dev/null || echo 'timer: not enabled (expected)'
systemctl is-enabled infraops-auto-deploy.service 2>/dev/null || echo 'service: not enabled (expected)'
systemctl is-active infraops-auto-deploy.timer 2>/dev/null || true
# If enabled: systemctl disable --now infraops-auto-deploy.timer
# Do not systemctl start infraops-auto-deploy.service

# 2) Production deploy env stay unset
grep -E '^(INFRAOPS_ALLOW_PRODUCTION_DEPLOY|INFRAOPS_ALLOW_PHYSICAL_WRITES)=' /etc/infraops/agent.env 2>/dev/null || true
# INFRAOPS_ALLOW_PRODUCTION_DEPLOY must be unset; INFRAOPS_ALLOW_PHYSICAL_WRITES=0

# 3) Authorization — if the file exists, it must NOT name #23 or main
python3 -B - <<'PY'
import json, pathlib, sys
p = pathlib.Path("/root/infraops-release-authorization.json")
if not p.is_file():
    print("auth file absent (ok for prep)")
    sys.exit(0)
a = json.loads(p.read_text())
c = a.get("authorized_commit")
forbid = {
    "b6949566332ca4df4ba18aa13d2f9ae8c23958a7",  # PR #23
}
print("authorized_commit", c, "scope", a.get("scope"), "physical_writes", a.get("physical_writes"))
if c in forbid:
    raise SystemExit("FAIL: authorization names PR #23 — refuse V2.38 deploy")
if a.get("physical_writes") is not False:
    raise SystemExit("FAIL: physical_writes must be false")
if a.get("scope") != "software_install_only":
    raise SystemExit("FAIL: scope must be software_install_only")
print("auth guard ok")
PY

# 4) Never fetch/checkout V2.39 for this install
git -C "$REPO" rev-parse HEAD
test "$(git -C "$REPO" rev-parse HEAD)" != "$FORBID_PR23"
# git fetch origin feature/jarvis-v239-autonomous-intelligence  — do NOT use as CANDIDATE

# 5) Image identity — refuse CI rebuild even if tagged
python3 -B - <<PY
import subprocess, os
forbid = os.environ["CI_REBUILD"]
exact = os.environ["EXACT_IMAGE"]
out = subprocess.check_output(["docker","images","-q","--no-trunc"], text=True)
ids = set(x.strip() for x in out.splitlines() if x.strip())
print("exact present", exact in ids)
if forbid in ids:
    print("WARN: CI rebuild 02dae700 is on disk — do not tag, compose, or start it")
PY
```

**Abort if:** `CANDIDATE` equals `$FORBID_PR23`; authorization commit is #23 or `origin/main` V2.38-without-#19; running/prepared image is `$CI_REBUILD`; `INFRAOPS_ALLOW_PRODUCTION_DEPLOY=1` during preparation.

---

## §0 — Procedure approval (execute still NO)

Preparation commands in §1 are allowed. `--apply`, merge of #19/#21/#23, freeze lift, Emergency Stop clear, and physical writes stay **forbidden** until a **later** execute sign-off (not this publication).

- [ ] I will promote **only** Exact `f98a2ed9…` from tar `9950e9fc…`.
- [ ] I will **not** auto-deploy `origin/main`, PR **#23**, or image `02dae700…`.
- [ ] Pre-prod 72h remains **NOT PASSED**.
- [ ] Auto-recovery waits for smoke **and** a later explicit approval.

Operator / date: _______________________  
**Preparation approved:** ☐ YES (this publication) · **Execute / `--apply`:** ☐ NO (default)

---

## Ordered commands (observe-only first)

Host: Intel NUC `192.168.7.25`. `sudo -i`. Do **not** run **APPLY** or **ROLLBACK-LIVE** during preparation.

### 0. Pins + auto-deploy guard

Paste **Pins** then **Guard** above. Checkpoint: timer disabled; auth not #23; HEAD ≠ `$FORBID_PR23`.

### 1. Fetch PR #19 only

```bash
git -C "$REPO" fetch --no-tags origin feature/jarvis-next-generation
git -C "$REPO" rev-parse --verify origin/feature/jarvis-next-generation^{commit}
test "$(git -C "$REPO" rev-parse origin/feature/jarvis-next-generation^{commit})" != "$FORBID_PR23"
python3 -B "$REPO/scripts/release_artifacts.py" --verify
# pin 5faddb6758d20ffb78a6a7caa854656e93b5ee93
```

**Checkpoint:** `--verify` PASS. Ref is #19, not #23, not `main`.

### 2. NUC preflight (read-only)

```bash
python3 -B -c "from pathlib import Path; import scripts.deploy as d; print(d.application_version(Path('/opt/infraops-ai/app.py').read_bytes()))"
cd "$REPO"
python3 -B -c "from upgrades.migration_framework import validate_all; print(validate_all() or 'ok')"
df -h / /var/lib/infraops /var/lib/infraops-deploy /opt /tmp
free -h
python3 -B scripts/production_preflight.py
docker compose -f /opt/infraops-ai/docker-compose.yml ps
systemctl status infraops-executor-v24.service --no-pager
# Do NOT stop/restart

ls -ld /opt/infraops-ai/app.py /opt/infraops-executor/executor.py \
  /var/lib/infraops/history.db /var/lib/infraops-deploy/backups \
  /etc/infraops/agent.env "$CONFIG" "$PROD_CFG" "$SIGNERS"

stat -c '%a %U %n' /run/secrets/openai /run/secrets/jarvis_admin_password 2>/dev/null || true
grep -E '^[A-Z0-9_]+=' /etc/infraops/agent.env | cut -d= -f1

docker compose -f /opt/infraops-ai/docker-compose.yml ps -q | head -1 | xargs -r docker inspect --format '{{.Image}} {{.Config.User}} {{.Name}}'
curl -sS -o /dev/null -w 'health:%{http_code}\n' http://127.0.0.1:8090/health || true
curl -sS -o /dev/null -w 'ready:%{http_code}\n'  http://127.0.0.1:8090/ready  || true

python3 -B -c "import json,pathlib; p=pathlib.Path('/var/lib/infraops-deploy/state.json.pending'); print('pending', p.exists()); print(p.read_text()[:800] if p.exists() else 'none')"
# If candidate_start_attempted=true → STOP; manual reconcile; do not apply

python3 -B "$REPO/scripts/release_authorization.py" write \
  --path "$AUTH" --commit "$CANDIDATE" \
  --operator "operator@$(hostname)" --scope software_install_only --force
python3 -B "$REPO/scripts/release_authorization.py" verify --path "$AUTH" --candidate "$CANDIDATE"
chmod 600 "$AUTH"
# expect physical_writes false; authorized_commit != FORBID_PR23

python3 -B "$REPO/scripts/deploy.py" \
  --repo "$REPO" --config "$CONFIG" --ref "$CANDIDATE" \
  --authorization "$AUTH" --signers "$SIGNERS" \
  --production-config "$PROD_CFG" --discover --preflight-only

python3 -B "$REPO/scripts/nuc_discovery.py" | tee /root/infraops-nuc-inventory.json
```

**Checkpoint:** decision `GO` / `GO_SOFTWARE_ONLY`; `physical_writes_authorized=false`. Preflight **≠** apply.

### 3. Backup (preserve previous working install)

Does not stop live services. Do not `docker rmi` / prune.

```bash
umask 077
mkdir -p "$PRESERVE"
date -Is | tee "$PRESERVE/started-at.txt"
echo "$CANDIDATE" > "$PRESERVE/intended-candidate.txt"
echo "$EXACT_IMAGE" > "$PRESERVE/exact-image.txt"

python3 -B - <<'PY'
import hashlib, json, subprocess
from pathlib import Path
cfg = json.loads(Path("/root/infraops-deploy.json").read_text())
out = Path("/var/lib/infraops-deploy/preserve-pre-v238")
def sha(p):
    p = Path(p)
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None
meta = {"agent_path": cfg["agent_path"], "executor_path": cfg["executor_path"],
        "agent_sha256": sha(cfg["agent_path"]), "executor_sha256": sha(cfg["executor_path"])}
cid = subprocess.check_output(["docker","compose","-f","/opt/infraops-ai/docker-compose.yml","ps","-q"], text=True).splitlines()
if cid:
    meta["container_id"] = cid[0]
    meta["image_id"] = subprocess.check_output(["docker","inspect","--format","{{.Image}}", cid[0]], text=True).strip()
(out / "live-identity.json").write_text(json.dumps(meta, indent=2))
print(json.dumps(meta, indent=2))
PY

PREV_IMAGE=$(python3 -c "import json; print(json.load(open('/var/lib/infraops-deploy/preserve-pre-v238/live-identity.json')).get('image_id') or '')")
test -n "$PREV_IMAGE"
test "$PREV_IMAGE" != "$CI_REBUILD" || echo "WARN: live image is CI rebuild — still preserve it; do not promote it as Exact"
docker image tag "$PREV_IMAGE" infraops-ai-agent:pre-v238-preserve
docker save -o "$PRESERVE/previous-agent-image.tar" "$PREV_IMAGE"
sha256sum "$PRESERVE/previous-agent-image.tar" | tee "$PRESERVE/previous-agent-image.tar.sha256"

python3 -B "$REPO/scripts/sqlite_backup.py" /var/lib/infraops/history.db "$PRESERVE/history.db"
cp -a /opt/infraops-executor/audit/operations.jsonl "$PRESERVE/operations.jsonl" 2>/dev/null || true
ls -l "$PRESERVE"
```

**Checkpoint:** preserve dir complete; previous image tagged.

### 4. Exact tar + fresh vuln (do not rebuild)

```bash
echo "$TAR_SHA  /root/infraops-f98a2ed9.tar.gz" | sha256sum -c -
gzip -dc /root/infraops-f98a2ed9.tar.gz | docker load
docker image inspect "$EXACT_IMAGE" --format '{{.Id}} {{.Config.User}}'
test "$(docker image inspect "$EXACT_IMAGE" --format '{{.Id}}')" = "$EXACT_IMAGE"
test "$(docker image inspect "$EXACT_IMAGE" --format '{{.Id}}')" != "$CI_REBUILD"
docker image tag "$EXACT_IMAGE" "$IMAGE_TAG"

# Fresh scan of LOADED Exact Id — do not run aud_r2_02_production_image_scan.py (builds)
trivy image --scanners vuln --severity CRITICAL,HIGH,MEDIUM,LOW --exit-code 1 "$EXACT_IMAGE"

git -C "$REPO" -c gpg.format=ssh \
  -c "gpg.ssh.allowedSignersFile=$SIGNERS" \
  -c gpg.minTrustLevel=fully \
  verify-commit "$CANDIDATE"
```

**Checkpoint:** tar `9950e9fc…`; image Id Exact; Trivy Crit/High 0; unsigned commit → stay NO-GO for apply.

### 5. Cloudflare enrollment + origin isolation (manual dashboard; no agent API)

- Tunnel → `http://127.0.0.1:8090`. No public `A`/`AAAA` to NUC. WAN ↛ 8090.
- Access MFA allowlist; TEAM+AUD **together**; enrollment map **non-empty**.
- Hooks hostname: Bearer ≠ admin; HMAC on; Host gate; `recovery_authorized_by_webhook: false`.
- Public interactive enable **NO** until security acceptance.

```bash
# Names only
grep -E '^(JARVIS_HTTP_BIND|JARVIS_CF_ACCESS_SSO|INFRAOPS_OPERATING_MODE|INFRAOPS_ALLOW_PHYSICAL_WRITES)=' /etc/infraops/agent.env | cut -d= -f1,2
# JARVIS_HTTP_BIND=127.0.0.1  MODE=shadow  PHYSICAL=0
```

In-repo: `docs/jarvis-next-generation/CLOUDFLARE_LIVE_ENROLLMENT.md`, `CLOUDFLARE_ZERO_TRUST_MANUAL.md`.

**Checkpoint:** origin closed; Access fail-closed without JWT.

### 6. RC-05 gallery (do not auto-pass)

| Pack | Path |
|------|------|
| FINAL-RC gallery | `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/media/final-rc-ui-gallery/` |
| Login-gate / home / infra / incidents / JARVIS / more | `…/desktop1920/*.png` · `…/desktop1440/*.png` · `…/iphone/*.png` · `…/ipad-portrait/*.png` · `…/ipad-landscape/*.png` |
| Try Live / preview | `…/try-live.html` · `…/generated-app-interactive-preview.html` |
| Human review pack | `/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/media/pic-rc05-human-review/` |
| Human preview | `…/pic-rc05-human-review/try-live.html` · `…/generated-app-interactive-preview.html` |

Operator: ☐ PASS · ☐ FAIL. Gallery CI ≠ human accept. Honest degraded home on `/health` 503 (agent `b838674e…`). JI = façades only.

### 7. Residuals (unsigned unless you signed)

`deploy/sec15-medium-low-acceptances.json` → `operator_approved[]` **empty**.

| ID | Sev | Call |
|----|-----|------|
| SEC15-ML-001 | Low | ☐ accept+expiry · ☐ reject |
| SEC15-ML-002 | Medium | ☐ accept+expiry · ☐ reject |
| SEC15-ML-003 | Low | ☐ accept+expiry · ☐ reject |
| BUG-FR-057 P2 chrome | accept-as-known proposed | ☐ |
| TD-08 dual journal | defer post-V2.38 proposed | ☐ |
| runtime.py 3820 LOC | defer post-V2.38 proposed | ☐ |
| JI-01…15 original DoD | façades-only proposed | ☐ |

Silence ≠ accept. Never Crit/High in this register.

### 8. APPLY — **commented** (not authorized by preparation)

```bash
# FORBIDDEN until later execute authorization + freeze lift:
# test "$CANDIDATE" != "$FORBID_PR23"
# export INFRAOPS_ALLOW_PRODUCTION_DEPLOY=1
# export INFRAOPS_REQUIRE_INTERACTIVE_CONFIRM=1
# bash "$REPO/deploy/install.sh" "$CANDIDATE"
# Abort if started .Image != $EXACT_IMAGE or == $CI_REBUILD
```

Stay `INFRAOPS_OPERATING_MODE=shadow`. Keep `pre-v238-preserve`.

### 9. Observe-only smoke (after a future apply — not now)

Emergency Stop **engaged**. `--scope software_install` only.

```bash
curl -sS -D- http://127.0.0.1:8090/health -o /tmp/health.body
curl -sS -D- http://127.0.0.1:8090/ready  -o /tmp/ready.body
python3 -B "$REPO/scripts/production_readiness.py" \
  --health-url http://127.0.0.1:8090/health --ready-url http://127.0.0.1:8090/ready \
  --expected-version 2.38 --expected-commit "$CANDIDATE" \
  --state-path /var/lib/infraops-deploy/state.json \
  --database "$(jq -r '.database_paths[0]' "$CONFIG")" \
  --agent-path "$(jq -r '.agent_path' "$CONFIG")" \
  --executor-path "$(jq -r '.executor_path' "$CONFIG")" \
  --discover-processes --scope software_install

python3 -B "$REPO/scripts/shadow_acceptance.py" --production-config "$PROD_CFG"
# Grafana webhook: valid Bearer+HMAC+Host → inbox; recovery_authorized_by_webhook false
# JARVIS UI via Access; Jira outbox observe only; no PRODUCTION_* fill
```

**Checkpoint:** running `.Image` = `$EXACT_IMAGE`; eUID 10001; agent/executor SHAs match; no physical writes.

### 10. Auto-recovery — **only after smoke + later explicit approval**

Do **not** enable in this preparation.

| Stage | When | Forbidden |
|-------|------|-----------|
| Observe | After apply + smoke | Dispatch, E-Stop clear, `PRODUCTION_*` |
| Software recovery | **Separate** operator approval **after** smoke | PR #23 bits, physical adapters, `02dae700` |
| Physical writes | Separate write authorization | This procedure |

`--scope recovery_execution` only after documented E-Stop clear. Webhook must never authorize recovery.

### 11. 72h production monitoring (post-deploy exception — do not start now)

Pre-prod 72h **NOT PASSED**. Do not start until execute authorization **and** running image is Exact.

```bash
# CID=$(docker compose -f /opt/infraops-ai/docker-compose.yml ps -q | head -1)
# test "$(docker inspect --format '{{.Image}}' "$CID")" = "$EXACT_IMAGE"
# systemd-run … m69_stability_orchestrator.py --duration 259200 --interval 60 …
```

### 12. Rollback checkpoints (app ≠ device)

**Honesty:** `deploy/rollback.sh` calls `deploy.py --rollback`, which is **not** on argparse. Prefer manual preserve restore.

```bash
ls -1 /var/lib/infraops-deploy/backups
# Isolated rehearsal (no live paths):
# MANIFEST_SHA=$(sha256sum /var/lib/infraops-deploy/backups/"$BACKUP_ID"/deployment.json | awk '{print $1}')
# install -d -m 700 /root/infraops-restore-rehearsal
# python3 -B "$REPO/scripts/restore_rehearsal.py" \
#   /var/lib/infraops-deploy/backups/"$BACKUP_ID" \
#   /root/infraops-restore-rehearsal/r1 \
#   --manifest-sha256 "$MANIFEST_SHA" --agent-database database-0.sqlite

# LIVE restore — later execute only:
# E-Stop first. docker load "$PRESERVE/previous-agent-image.tar"
# compose up --no-build --pull never using pre-v238-preserve
# Do not mix newer DB with older sources if candidate_start_attempted
# bash "$REPO/deploy/rollback.sh" "$BACKUP_ID"   # may fail argparse; then manual
```

**Rollback immediately if:** running image ≠ Exact (incl. `02dae700`); Crit/High on fresh Exact scan; Access fail-open; webhook authorizes recovery; unexplained claims; physical write without auth; 72h identity drift; RC-05 FAIL.

---

## Non-actions (this publication)

- No NUC `--apply`, no merge of #19 / #21 / #23, no Exact rebuild, no bind overwrite.
- No auto-deploy from `origin/main`. No promote of `02dae700…`.
- No physical writes. No pre-prod 72h PASS claim.
- No auto-recovery until smoke **and** a later explicit approval.

**Production execute: NO-GO.** Preparation only.
