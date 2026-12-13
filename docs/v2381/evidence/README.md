# V2.38.1 remount image evidence

CI job `v2381-remount-image` writes:

- `v2381-remount-image-evidence.json` (+ `.sha256`)
- `remount-manifest.json`
- optional `trivy-v2381-remount-image.json`

These artifacts prove a **new** `infraops-ai:2.38.1-remount` image distinct from frozen Exact `sha256:f98a2ed9…`. They do **not** authorize NUC apply or production GO.
