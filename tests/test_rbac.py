"""SEC-03 RBAC deny-by-default unit tests."""
from __future__ import annotations

import unittest

from resolver import rbac


class RbacTests(unittest.TestCase):
    def test_unknown_role_and_permission_denied(self):
        self.assertFalse(rbac.has_permission("nope", rbac.PERM_API_READ))
        self.assertFalse(rbac.has_permission(rbac.ROLE_ADMIN, "not.a.perm"))
        self.assertFalse(rbac.has_permission(None, rbac.PERM_API_READ))

    def test_role_matrix(self):
        self.assertTrue(rbac.has_permission(rbac.ROLE_VIEWER, rbac.PERM_API_READ))
        self.assertFalse(rbac.has_permission(rbac.ROLE_VIEWER, rbac.PERM_API_WRITE))
        self.assertTrue(rbac.has_permission(rbac.ROLE_OPERATOR, rbac.PERM_RECOVERY_EXECUTE))
        self.assertFalse(rbac.has_permission(rbac.ROLE_OPERATOR, rbac.PERM_AUTH_PASSWORD_RECOVERY))
        self.assertTrue(rbac.has_permission(rbac.ROLE_ADMIN, rbac.PERM_AUTH_PASSWORD_RECOVERY))
        self.assertFalse(rbac.has_permission(rbac.ROLE_MACHINE, rbac.PERM_AUTH_PASSWORD_RECOVERY))
        self.assertTrue(rbac.has_permission(rbac.ROLE_MACHINE, rbac.PERM_RECOVERY_EXECUTE))

    def test_permission_for_http_mapping(self):
        self.assertEqual(rbac.permission_for_http("GET", "/topology"), rbac.PERM_API_READ)
        self.assertEqual(rbac.permission_for_http("POST", "/chat"), rbac.PERM_API_WRITE)
        self.assertEqual(rbac.permission_for_http("POST", "/resolver"), rbac.PERM_RECOVERY_EXECUTE)
        self.assertEqual(rbac.permission_for_http("POST", "/auth/password"), rbac.PERM_AUTH_PASSWORD_CHANGE)
        self.assertEqual(rbac.permission_for_http("POST", "/auth/recovery"), rbac.PERM_AUTH_PASSWORD_RECOVERY)
        self.assertEqual(rbac.permission_for_http("POST", "/operator-config"), rbac.PERM_SETTINGS_ADMIN)
        # Viewer api.read must not cover operational Premium UX / WAN / recovery reads.
        self.assertEqual(rbac.permission_for_http("GET", "/wan-health"), rbac.PERM_API_WRITE)
        self.assertEqual(
            rbac.permission_for_http("GET", "/recovery-readiness"), rbac.PERM_API_WRITE
        )
        self.assertEqual(
            rbac.permission_for_http("GET", "/api/premium-ux/operations"),
            rbac.PERM_SETTINGS_ADMIN,
        )
        self.assertEqual(
            rbac.permission_for_http("GET", "/api/premium-ux/operations/digital_twin"),
            rbac.PERM_SETTINGS_ADMIN,
        )
        self.assertEqual(
            rbac.permission_for_http("GET", "/api/premium-ux/status"),
            rbac.PERM_API_READ,
        )
        self.assertEqual(
            rbac.permission_for_http("POST", "/api/premium-ux/go-nogo"),
            rbac.PERM_SETTINGS_ADMIN,
        )
        self.assertFalse(
            rbac.has_permission(rbac.ROLE_VIEWER, rbac.PERM_SETTINGS_ADMIN)
        )
        self.assertFalse(rbac.has_permission(rbac.ROLE_VIEWER, rbac.PERM_API_WRITE))

    def test_identity_allows(self):
        viewer = rbac.Identity(kind="browser", role=rbac.ROLE_VIEWER, username="v")
        self.assertTrue(rbac.identity_allows(viewer, rbac.PERM_API_READ))
        self.assertFalse(rbac.identity_allows(viewer, rbac.PERM_RECOVERY_ADMIN))
        self.assertFalse(rbac.identity_allows(None, rbac.PERM_API_READ))

    def test_permissions_cover(self):
        rbac.assert_permissions_cover()


if __name__ == "__main__":
    unittest.main()