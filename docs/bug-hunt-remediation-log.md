# Bug-hunt remediation log (continuation)

Branch: `fix/f4-coverage-completion`.

## 2026-12-06 — P0/P1 fencing and lifecycle

Audits: [Audit P0 safety paths](f09c5dbf-3df4-48e2-85cf-dc2ecc6cf34c), [Audit lifecycle and persistence](a6b58e6e-b4db-44c0-aa28-669daf6983d2).

| ID | Fix |
|----|-----|
| BUG-ALLOY-FENCE-RPC | Alloy dispatch uses `full_auto_docker_start`; one attempt only |
| BUG-ALLOY-ATTEMPTS-IDENTITY | Attempts locked to 1; verification hashes `:1` |
| BUG-DOCKER-APPLY-TRUE | Unfenced Docker apply re-reads running state before success |
| BUG-TOKEN-ORDINARY-WEAK | Ordinary tokens require `attempts=1`, block active forward sequences; allow awaiting_approval mint |
| BUG-RPC-FENCE-FAILOPEN | Unfenced writes require `INFRAOPS_ALLOW_UNFENCED_WRITES=1` |
| BUG-FWD-CLAIM-SCHEMA | Inventory emits `{dispatch,target,kind}`; release accepts `dispatch_id` alias |
| BUG-SOURCE-HEALING-DRIFT | Legacy auto Alloy writes disabled; proposals require `id==aid` |
| Fenced manual approval token | Ordinary token SQL includes awaiting_approval + operation bind |
| Incident supersession wipe | Preserve session/report/proposal on incident upsert |
| verified_repair before CAS | Phase move first; outcomes only after verification_review |
| mark_recovery empty fail-open | Empty reservations fail closed unless multi/forward gate owns episode |
| Multi bind after dispatching | Bind multi gate while resolving, then advance phase |
| Local finish_reason fail-open | Require explicit `finish_reason==stop` |

Local full `unittest discover` on Windows previously reported many chmod/environment errors; GitHub Actions remains the acceptance suite.
