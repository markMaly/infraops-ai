# Copilot Instructions

## Project Guidelines
- Follow the authoritative architecture and change rules in `docs/architecture/ARCHITECTURE.md`. Existing exceptions are not permission to introduce new violations.
- Give production modules and packages responsibility-based names; do not use audit, remediation, or temporary phase names.
- InfraOps incident resolver should follow Grafana firing → diagnosing → resolving → verifying; failed verification loops back to resolution until verified fixed, then resolved. Persist actions, methods, evidence and outcomes to reuse successful fixes for future matching incidents, rather than only diagnosing and waiting for Grafana resolved.
