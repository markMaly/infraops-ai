# Exact TAR identity pack (`f98a2ed9`)

Not a production release. Not a registry image. **NO-GO** for merge / NUC / deploy.

This directory holds **small** checksums and OCI metadata extracted from
`infraops-f98a2ed9.tar.gz` (36 866 833 bytes). The tar itself is **not** in git
(deployable image bytes). Full tar is the GitHub **prerelease** asset
[evidence-exact-f98a2ed9](https://github.com/markMaly/infraops-ai/releases/tag/evidence-exact-f98a2ed9)
(asset digest `sha256:9950e9fc…`). Start at `../pr19-final-01-exact-tar-evidence.md`.

| File | Role |
|------|------|
| `identity.json` | Pin map: Exact Id, tar SHA, agent/executor, SBOM, CI rebuild Id |
| `infraops-f98a2ed9.tar.gz.sha256` | Transport checksum `9950e9fc…` |
| `oci-index.json` | Exact tar `index.json` bytes (points at manifest digest `f98a2ed9…`) |
| `oci-manifest.json` | **Raw** image-manifest blob (3154 bytes). `sha256(file)` **is** bind config Id `f98a2ed9…`. Not pretty-printed. |
| `oci-config.json` | **Raw** config blob (4115 bytes). `sha256(file)` **is** `673b1d52…`. Not the promote Id. |
| `oci-layout.json` | Exact tar `oci-layout` bytes |
| `docker-save-manifest.json` | Exact tar `manifest.json` bytes (`RepoTags: null`) |
| `ci-prod-equivalent-accept-7381255.json` | GitHub Actions artifact copy: `exact_digest_match: false`, accepted `02dae700…` |

Do not retag `673b1d52…` or `02dae700…` as Exact.
