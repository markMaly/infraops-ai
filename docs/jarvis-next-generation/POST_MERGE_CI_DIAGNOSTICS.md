# JARVIS | Post-merge CI diagnostics

**Status** Ready for development  
**Branch** `feature/jarvis-post-merge-ci-diagnostics`  
**Starting commit** `9b6e2c39e7dcbf562237ea6cc31539148852c82d` on main  
**Scope** Read-only developer CLI and tests. No changes to the current release.

## User story

After merging a PR, I want one command to show which CI workflows ran on the landed commit, what is missing and what to check next. A green PR can coexist with zero visible push runs. This happened during the first check after PR #56 and was documented earlier in [main post-merge hardening](../production-readiness/MAIN_POST_MERGE_HARDENING.md). An empty response alone does not establish a cause.

## Operator experience

```sh
python scripts/post_merge_ci.py --ref main
python scripts/post_merge_ci.py --ref main --sha 9b6e2c39e7dcbf562237ea6cc31539148852c82d --json
python scripts/post_merge_ci.py --ref main --wait 600 --poll 30
```

Default to one snapshot. Resolve main once to a full SHA. An explicit SHA must match main. Recheck the ref before reporting success and on each poll. Stop with STALE_HEAD if it moved and show both SHAs. Never silently follow a new commit.

Print the repository, ref, SHA, UTC observation time, overall result, one row per expected workflow and an actionable next step. Include attempt, run URL and failed or missing jobs when available. With --json, print a single versioned JSON object to stdout with equivalent fields, stable ordering, reason codes and production_go=false. Keep diagnostics on stderr. No token, headers, raw responses or job logs in output.

Example for a successful API query returning no matching runs after the wait budget expires

```text
NO_RUNS  main  9b6e2c39  0/6 workflows observed
Inspect Actions for this SHA and check push triggers on main.
Production authorization remains unchanged.
```

## Implementation

1. Inspect scripts/collect_ci_matrix.py, scripts/github_oidc_identity.py and the workflow definitions at the target commit. Reuse WORKFLOWS, pagination and identity validation where compatible. Keep existing collector semantics and published evidence formats intact. Add a separate pure classifier with an injectable clock and read-only GitHub adapter. Use the existing environment token convention and no new service.
2. Fetch all pages for the exact SHA. Filter to push events on main **before** choosing the latest run number and attempt per workflow. Validate repository and head repository IDs, workflow path and ID, SHA, job binding and check identity. Never borrow PR, dispatch, fork or other-branch results. Discard changed snapshots completely. Bound retries and request timeouts by one monotonic deadline. Never fall back to a previous passing attempt.
3. Derive required jobs from the collector. For this post-completion report also require trusted-release-finalize in resolver-tests. Keep it outside the matrix collected by that job to avoid a circular dependency. Baseline is six workflows, 27 matrix jobs and one finalizer. Require successful workflow conclusions as well as successful required jobs.
4. Give one specific next action for each outcome. For missing workflows show expected paths and link to Actions filtered by branch. For failures link to the current run. For API failures distinguish missing credentials, access denied, rate limits and transport errors. Never infer disabled Actions from an empty list.

## Acceptance matrix

| Fixture | Expected result | Exit |
|---|---|---|
| All matching runs, jobs and finalizer successful on stable main | PASS | 0 |
| No matching runs, including PR-only success | NO_RUNS | 2 |
| Some workflows absent, none failed or active | MISSING_WORKFLOW | 2 |
| Queued, running or newer attempt still pending | PENDING | 2 |
| Failed, cancelled, timed out, skipped or missing required job in a completed run | FAILED | 1 |
| Finalizer failed despite 27 green matrix jobs | FAILED | 1 |
| Ref moved or explicit SHA differs | STALE_HEAD | 3 |
| Ambiguous identity, conflicting conclusions or unstable snapshot at deadline | INVALID_EVIDENCE | 3 |
| Authentication, permissions, pagination, rate limit or network failure | API_ERROR | 3 |

Evaluate access and evidence errors before reporting CI results. A confirmed failure takes precedence over pending or missing workflows in a valid snapshot. Poll only pending or absent results and transient snapshot changes. At timeout preserve the last stable incomplete reason unless the last snapshot was inconsistent. Include elapsed time and a timeout flag. Reject invalid arguments before any request.

## Verification and delivery

- Add tests/test_post_merge_ci.py using synthetic fixtures, fake time and no network. Cover every row, pagination, mixed events on one SHA, a rerun replacing a pass, finalizer still running, changed snapshots, a moved ref, token redaction and a ban on non-GET requests. Assert exit codes and both output formats.
- Run the new tests and existing collector regression suite from the repository root.

```sh
PYTHONPATH=tests:.:scripts python -m unittest test_post_merge_ci test_github_oidc_and_ci_matrix
git diff --check
```

- Document usage and sample outputs alongside the existing post-merge guide. In the draft PR include test counts and sanitized examples for PASS, NO_RUNS and FAILED. Label simulated output. If a read-only live check is available, record the observed SHA and result separately.
- No workflow dispatch, reruns, empty trigger commits, signing, release approvals, NUC access, deployment or modifications to branch protection. Never merge automatically. A PASS describes CI only.
