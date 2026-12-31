"""Guided integration onboarding. Recovery is never granted automatically."""
from resolver.application.use_cases.integration_management import (
    integration_management_save,
    integration_management_test,
)
from resolver.domain.integrations.catalog import integration_catalog_entries, integration_catalog_require_adapter

ONBOARDING_STEPS = (
    "select_type",
    "identity",
    "credential",
    "test_connection",
    "permissions",
    "discover",
    "preview",
    "capabilities",
    "activate",
)


def integration_onboarding_start(integration_type):
    spec = integration_catalog_require_adapter(integration_type)
    return {
        "step": 1,
        "steps": list(ONBOARDING_STEPS),
        "integration_type": integration_type,
        "capabilities": list(spec["capabilities"]),
        "recovery_granted": False,
        "catalog": integration_catalog_entries(),
    }


def integration_onboarding_advance(database, draft, *, actor, role, observed=None):
    draft = dict(draft or {})
    step = int(draft.get("step") or 1)
    if step < 1 or step > 9:
        raise ValueError("invalid_step")
    if step >= 2:
        integration_catalog_require_adapter(draft.get("integration_type"))
    saved = None
    diagnostic = None
    if step >= 3 and draft.get("id"):
        draft["recovery_enabled"] = False
        saved = integration_management_save(database, draft, actor=actor, role=role, activate=False)
    if step >= 4 and draft.get("id"):
        diagnostic = integration_management_test(database, draft["id"], observed=observed)
    if step == 9:
        if not diagnostic or diagnostic.get("state") not in ("HEALTHY", "DEGRADED", "AUTHORIZATION_FAILED"):
            raise ValueError("activation_requires_diagnostic")
        if diagnostic.get("state") == "AUTHENTICATION_FAILED":
            raise ValueError("activation_blocked")
        draft["monitoring_enabled"] = draft.get("monitoring_enabled") is True
        draft["recovery_enabled"] = False
        saved = integration_management_save(database, draft, actor=actor, role=role, activate=True)
    return {
        "step": step,
        "next_step": min(9, step + 1),
        "draft": saved,
        "diagnostic": diagnostic,
        "recovery_granted": False,
        "discovery": {"read_only": True, "resources": draft.get("discovered") or [], "mutated": False},
        "jira_issue_created": False,
    }
