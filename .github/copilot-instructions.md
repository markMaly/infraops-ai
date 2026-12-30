# Copilot Instructions

## Project Guidelines
- Follow the authoritative architecture and change rules in `docs/architecture/ARCHITECTURE.md`. Existing exceptions are not permission to introduce new violations.
- Name source, tests and operational modules for their responsibilities, not audits, rounds, phases or temporary fixes; retain version identifiers only when required by established protocols, migrations or releases.
- Reuse established components and keep contracts, orchestration, infrastructure adapters, presentation and composition in their respective boundaries. Check consumers and generated-runtime compatibility before moving code.
- InfraOps incident resolver should follow Grafana firing → diagnosing → resolving → verifying; failed verification loops back to resolution until verified fixed, then resolved. Persist actions, methods, evidence and outcomes to reuse successful fixes for future matching incidents, rather than only diagnosing and waiting for Grafana resolved.
