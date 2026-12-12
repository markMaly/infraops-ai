# Phase II status snapshot

Audited initial SHA: `40e9c0854c986e5fdbb0ce73a70c5f2f0421ee63`  
Final implementation SHA (this branch HEAD at doc authoring): see `git rev-parse HEAD` on `fix/bug-201-202-forward-quarantine`  
PR: https://github.com/markMaly/infraops-ai/pull/3  
Do not merge to main. Do not deploy. Do not enable unaccepted physical writes.

## Confirmed fixes this phase

| Severity | ID | Fix |
|----------|----|-----|
| P0 | PR-AUD-001/002/003 | Relational DNS release ledger, active reservation always blocks, lab/production authority split |
| P0 | AUTH-INV | Complete write-path inventory + mandatory gate helper |
| P1 | PR-AUD-004 | Signed DR attestation; digest markers never verify |
| P1 | PR-AUD-005 | AI health schema, monotonic persistence, model≠inference |
| P1 | PR-AUD-006/007 | Protected collector entrypoint; host metrics awareness |
| P1 | UBUNTU-1 | Ubuntu network/systemd/self-heal/reboot contracts |
| P1 | STAGE-1 | Staging compose harness |
| P1 | QNAP-SESS | Bounded QNAP session + credential redaction |

## Local focused regression (agent host)

Executed successfully:

- `tests.test_dns_operator_release` (12)
- `tests.test_cross_site_dr_artifact_verifier` (5)
- `tests.test_ai_backend_health` (5)
- `tests.test_m69_collect_once` (5)
- `tests.test_recovery_authority` (5)
- `tests.test_ubuntu_host_adapter` (4)
- `tests.test_emergency_stop_write_paths` (1)
- `tests.test_qnap_session` (2)

Full suite / coverage / CI run IDs must be taken from GitHub Actions on the final candidate SHA. Do not treat pending or skipped jobs as green.

## Decisions

- Software RC work continues; production GO remains **NO-GO**.
- `PRODUCTION_ROLLBACK_ADAPTERS` and `PRODUCTION_MULTI_STEP_PLANS` remain empty.
- Extended 72-hour stability is not claimed.
- Live DNS/MikroTik/WAN/Malachov acceptance remains external.
