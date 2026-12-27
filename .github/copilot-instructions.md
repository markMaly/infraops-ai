# Copilot Instructions

## Project Guidelines
- Follow the authoritative architecture and change rules in `docs/architecture/ARCHITECTURE.md`. Existing exceptions are not permission to introduce new violations.
- InfraOps incident resolver should follow Grafana firing → diagnosing → resolving → verifying; failed verification loops back to resolution until verified fixed, then resolved. Persist actions, methods, evidence and outcomes to reuse successful fixes for future matching incidents, rather than only diagnosing and waiting for Grafana resolved.
