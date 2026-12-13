# PR #19 — Exact TAR identity evidence (FINAL-01)

**Timezone:** Europe/Bratislava · **2026-12-13 ~20:00 CET**  
**Repo:** `markMaly/infraops-ai` · **PR:** [#19](https://github.com/markMaly/infraops-ai/pull/19)  
**PR HEAD this evidence is based on:** `7381255090156b2205504f6f244ddb429e09f7c0` (`7381255`)  
**This document does not authorize merge, NUC install, freeze lift, or production deploy.** Final remains **NO-GO**.

Bind JSON was **not** rewritten. The Exact image was **not** rebuilt. Docker is **absent** on the worker that produced this pack (`docker load` not executed here).

Inspectable without the Agent Store:

- Identity pack: `docs/evidence/exact-f98a2ed9/`
- Full Exact tar (prerelease, **not** a product release): [evidence-exact-f98a2ed9](https://github.com/markMaly/infraops-ai/releases/tag/evidence-exact-f98a2ed9)  
  Download: [infraops-f98a2ed9.tar.gz](https://github.com/markMaly/infraops-ai/releases/download/evidence-exact-f98a2ed9/infraops-f98a2ed9.tar.gz)  
  GitHub asset digest: `sha256:9950e9fc45691add0552ea1119c4873f70d9537ccc93e787d74bb0641d53e2be` (matches sidecar)

---

## Verdict

| Gate | Result |
|------|--------|
| Exact tar exists (Agent Store, 36 866 833 bytes) | **PASS** — not committed (deployable image bytes) |
| Tar.gz SHA-256 | **PASS** `9950e9fc45691add0552ea1119c4873f70d9537ccc93e787d74bb0641d53e2be` |
| OCI index / image-manifest blob = bind `config_id` | **PASS** `sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca` |
| OCI config descriptor | `sha256:673b1d52eb1ecada44c752531288accd4471031719e68166024ec6c845311ee6` — **not** the promote Id |
| Agent SHA-256 | **PASS** `b838674e5111924ab5410c0714eee25f1b9e6231a1be415108ff5cdc6150ba0a` |
| Executor SHA-256 | **PASS** `8017fc967584363888fef3deb82e5b8a883e4d79ff847c0820a8c5fb97ef7405` |
| SBOM `docs/aud-r2-02-production-image-sbom.json` | **PASS** `6116da2ad7a6229e9d988f07824e74d6815a99ce53e248a88b997b331c4a9e44` |
| AUD-R4-02 `validate_bind` | **PASS** · `registry_manifest_digest: null` |
| `release_artifacts.py --verify` | **PASS** (content pin `5faddb67…`) |
| CI `prod-equivalent-accept` @ HEAD `7381255` | Job **success** with `exact_digest_match: false` |
| CI accepted image | `sha256:02dae7000381c10fd2f11f7b5a67e65c3201e36aa46386bec8516823196c17f9` — **not Exact** |
| Merge / NUC / prod | **NO-GO** |

---

## 1. Three hashes that must not be collapsed

Mixing these is how Exact gets greenwashed.

| Name | Full value | What it is | Promote? |
|------|------------|------------|----------|
| **Bind `config_id` / Docker Image ID** | `sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca` | `docker inspect .Id` on the bind host. In this tar it is also the **OCI image-manifest blob** digest (`index.json` → `manifests[0].digest` = `sha256(blobs/sha256/f98a2ed9…)`). | **Yes — only this.** |
| **OCI config descriptor** | `sha256:673b1d52eb1ecada44c752531288accd4471031719e68166024ec6c845311ee6` | SHA-256 of the image **config JSON** (`User=10001:10001`). docker-save `manifest.json` → `Config`. | **No.** Classic graphdriver may show this as `.Id` after `docker load`. Do not retag it as Exact. |
| **CI rebuilt Image ID** | `sha256:02dae7000381c10fd2f11f7b5a67e65c3201e36aa46386bec8516823196c17f9` | Fresh `docker build` inside GitHub Actions `prod-equivalent-accept` with `--allow-tip-rebind`. | **No.** `exact_digest_match` is **false**. |
| Bind `registry_manifest_digest` | **`null`** | No distinct RepoDigest after push/pull. | **Unverified.** A RepoDigest that merely repeats `f98a2ed9…` is still not registry-manifest proof. |
| Tar.gz (transport) | `9950e9fc45691add0552ea1119c4873f70d9537ccc93e787d74bb0641d53e2be` | SHA-256 of the gzip archive, not an image Id. | Fail-closed **before** `docker load`. |

Proof files:

- `docs/evidence/exact-f98a2ed9/oci-index.json` — raw tar `index.json`; descriptor size 3154 / digest `f98a2ed9…`
- `docs/evidence/exact-f98a2ed9/oci-manifest.json` — **raw** manifest blob; `sha256(file)=f98a2ed9…` (3154 bytes)
- `docs/evidence/exact-f98a2ed9/oci-config.json` — **raw** config blob; `sha256(file)=673b1d52…` (4115 bytes); `User` `10001:10001`
- `docs/evidence/exact-f98a2ed9/infraops-f98a2ed9.tar.gz.sha256` — transport checksum
- `docs/evidence/exact-f98a2ed9/identity.json` — full pin map
- `docs/evidence/exact-f98a2ed9/ci-prod-equivalent-accept-7381255.json` — copy of the CI artifact

---

## 2. Why CI reports `02dae700` vs expected `f98a2ed9` (honest)

GitHub job [`prod-equivalent-accept`](https://github.com/markMaly/infraops-ai/actions/runs/49146605958/job/151183643833) on run [49146605958](https://github.com/markMaly/infraops-ai/actions/runs/49146605958) **succeeded**. That success is **not** Exact digest match.

From the uploaded artifact `aud-r4-08-prod-staging-evidence` (id `16689193415`, expires `2027-03-13T18:24:33Z`):

| Field | Value |
|-------|--------|
| `status` | `PASS` |
| `expected_image_id` | `sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca` |
| `accepted_image_id` / `actual_image_id` | `sha256:02dae7000381c10fd2f11f7b5a67e65c3201e36aa46386bec8516823196c17f9` |
| `exact_digest_match` | **`false`** |
| `tip_rebind` / `tip_rebind_path` | **`true`** |
| `build_fingerprints.rebuilt_image_id` | same `02dae700…` |
| `agent_sha256` | `b838674e…` (matches bind) |
| `executor_sha256` | `8017fc96…` (matches bind) |
| `checkout_sha` / `tip_sha` | `3c53eb93dde5fe9148dd68a1c1d28d14ca8b0031` |

What that means:

1. `.github/workflows/staging-acceptance.yml` always passes `--allow-tip-rebind`. The harness **docker-builds** a managed image on `ubuntu-24.04`. It does **not** `docker load` the Exact tar (the tar is not in git).
2. `GITHUB_SHA` for `pull_request` is the **ephemeral merge commit** of the PR into `main` (`3c53eb93…` = PR `merge_commit_sha`), not PR HEAD `7381255`. That is a different git object than the bind commit `9551a72`.
3. Docker Image IDs are **not bit-reproducible** across hosts/times even when Dockerfile, lock, and generated agent/executor bytes match. The CI Image ID therefore **differs** from the bind config Id.
4. The job still prints `aud-r4-08-ok` because **tip rebind is allowed in CI**. `exact_digest_match: false` is recorded and must stay visible.
5. Matching agent/executor SHAs **do not** make `02dae700…` Exact. AUD-R4-02: `payload_sha_match_alone_insufficient`. Historical Trivy/SBOM authorize **only** `f98a2ed9…`.

`02dae700…` is also **not** the OCI config descriptor `673b1d52…`. Those are unrelated hashes. Do not claim CI rebuilt the same config blob.

**Do not promote, retag, or rebind to `02dae700…`.** A non-reproducible rebuild needs a **fresh** R4-02 scan before it could become a new Exact — and that would be a **different** Exact, not this one.

---

## 3. Bind pins (unchanged)

In-tree bind `docs/aud-r2-02-production-image-digest.json` @ `9551a72` ⊂ `7381255`:

| Field | Value |
|-------|--------|
| Image / `config_id` | `sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca` |
| Agent | `b838674e5111924ab5410c0714eee25f1b9e6231a1be415108ff5cdc6150ba0a` |
| Executor | `8017fc967584363888fef3deb82e5b8a883e4d79ff847c0820a8c5fb97ef7405` |
| Release content | `37b9e56fbb453ebebb5cee038e970044a19d05e824860fa8d3ebb718d0fa1473` |
| SBOM | `6116da2ad7a6229e9d988f07824e74d6815a99ce53e248a88b997b331c4a9e44` |
| Content pin | `377bf65d4831955ccf560361fea3374192c7c133` |
| `registry_manifest_digest` | `null` |
| `config_user` | `10001:10001` |
| Arch | amd64 · linux · 13 rootfs layers |

This run regenerated the v238 agent with hermetic CPython **3.12.3** (no Docker rebuild). Digests matched the bind.

**INVALIDATED (do not load / tag / push / start):** `9c57eb69…` · `b9433d94…` · `5347626e…` · `3da85b89…` · `0c319f78…` · any CI rebuild Id including `02dae700…`.

---

## 4. Independent verification (no Agent Store)

```bash
# From a checkout of this branch:
python3 -B scripts/aud_r4_02_image_evidence_integrity.py \
  --bind docs/aud-r2-02-production-image-digest.json
# expect config_id = sha256:f98a2ed9… and registry_manifest_digest null

# Sidecar lists the basename; check from that directory after placing the tar beside it.
# curl -L -o docs/evidence/exact-f98a2ed9/infraops-f98a2ed9.tar.gz \
#   https://github.com/markMaly/infraops-ai/releases/download/evidence-exact-f98a2ed9/infraops-f98a2ed9.tar.gz
( cd docs/evidence/exact-f98a2ed9 && sha256sum -c --strict infraops-f98a2ed9.tar.gz.sha256 )

python3 - <<'PY'
import hashlib, json
from pathlib import Path
root = Path("docs/evidence/exact-f98a2ed9")
def digest(p: Path):
    b = p.read_bytes()
    return "sha256:" + hashlib.sha256(b).hexdigest(), len(b), b
man_d, man_n, man_b = digest(root / "oci-manifest.json")
cfg_d, cfg_n, cfg_b = digest(root / "oci-config.json")
idx = json.loads((root / "oci-index.json").read_bytes())
man = json.loads(man_b)
cfg = json.loads(cfg_b)
ci  = json.loads((root / "ci-prod-equivalent-accept-7381255.json").read_text())
desc = idx["manifests"][0]
assert desc["digest"] == man_d == "sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca"
assert desc["size"] == man_n == 3154
assert man["config"]["digest"] == cfg_d == "sha256:673b1d52eb1ecada44c752531288accd4471031719e68166024ec6c845311ee6"
assert man["config"]["size"] == cfg_n == 4115
assert cfg["config"]["User"] == "10001:10001"
assert ci["exact_digest_match"] is False
assert ci["accepted_image_id"].startswith("sha256:02dae700")
print("identity_pack_ok")
PY
```

If you obtain the tar from the prerelease (or an operator copy):

```bash
# FAIL CLOSED on transport or index mismatch. Then:
# docker load -i infraops-f98a2ed9.tar.gz
# docker image inspect sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca
# If inspect fails and the host only addresses sha256:673b1d52… → STOP. Do not retag. Do not rebuild.
```

---

## 5. What this lane did **not** do

- No `docker build` / no Exact rebind / no bind JSON rewrite.
- No merge of PR #19, no NUC, no freeze lift, no registry push.
- No `docker load` (no daemon on this worker).
- Did **not** treat CI job success or matching payload SHAs as Exact digest match.

**Final verdict: NO-GO (kept).** Exact `sha256:f98a2ed9…` remains the only promote Id. CI `sha256:02dae700…` is a tip-rebind rebuild. OCI config `sha256:673b1d52…` is not the Image ID.
