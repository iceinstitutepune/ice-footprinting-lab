"""
Unit tests for target allowlist, scope policy, and activity permission enforcement.
"""

import unittest
from pathlib import Path

from ice_recon.scope import (
    InvalidDomainError,
    ScopeManager,
    ScopeViolationError,
    TargetScope,
)


class TestScopeEnforcement(unittest.TestCase):
    def setUp(self):
        self.scope_mgr = ScopeManager()

    def test_allowlist_contains_required_targets(self):
        """Ensure all five mandatory target domains are configured."""
        expected = [
            "fortunityacademy.com",
            "growbrite.in",
            "jamaliunited.com",
            "asquareclasses.com",
            "iceinstitute.in"
        ]
        allowlist = self.scope_mgr.allowlist
        for domain in expected:
            self.assertIn(domain, allowlist, f"Required target {domain} missing from allowlist")

    def test_disallowed_domain_rejection(self):
        """Ensure unapproved targets raise ScopeViolationError."""
        unauthorized_domains = [
            "google.com",
            "evil.com",
            "randomtarget.org",
            "facebook.com"
        ]
        for domain in unauthorized_domains:
            with self.assertRaises(ScopeViolationError):
                self.scope_mgr.get_target_scope(domain)

    def test_approved_hostnames_and_exclusions(self):
        """Verify excluded hosts are forbidden while approved hostnames pass."""
        scope = self.scope_mgr.get_target_scope("fortunityacademy.com")
        self.assertEqual(scope.domain, "fortunityacademy.com")
        self.assertEqual(scope.scope_reference, "ICE-SCOPE-2026-FA01")

        # In-scope hosts
        self.assertTrue(scope.is_hostname_approved("fortunityacademy.com"))
        self.assertTrue(scope.is_hostname_approved("www.fortunityacademy.com"))

        # Explicitly excluded hosts
        self.assertFalse(scope.is_hostname_approved("admin.fortunityacademy.com"))
        self.assertFalse(scope.is_hostname_approved("portal.fortunityacademy.com"))
        self.assertFalse(scope.is_hostname_approved("mail.fortunityacademy.com"))
        self.assertFalse(scope.is_hostname_approved("unknown.fortunityacademy.com"))

    def test_permitted_and_prohibited_activities(self):
        """Verify permitted activities pass and prohibited activities fail."""
        scope = self.scope_mgr.get_target_scope("iceinstitute.in")

        # Permitted passive activities
        self.assertTrue(scope.is_activity_permitted("dns_recon"))
        self.assertTrue(scope.is_activity_permitted("whois_rdap"))
        self.assertTrue(scope.is_activity_permitted("http_headers"))
        self.assertTrue(scope.is_activity_permitted("robots_sitemap"))
        self.assertTrue(scope.is_activity_permitted("tls_cert"))
        self.assertTrue(scope.is_activity_permitted("crt_sh"))
        self.assertTrue(scope.is_activity_permitted("tech_detect"))
        self.assertTrue(scope.is_activity_permitted("subdomain_passive"))
        self.assertTrue(scope.is_activity_permitted("baseline_recon"))

        # Prohibited active attacks
        self.assertFalse(scope.is_activity_permitted("active_subdomain_bruteforce"))
        self.assertFalse(scope.is_activity_permitted("port_scanning"))
        self.assertFalse(scope.is_activity_permitted("vulnerability_exploitation"))
        self.assertFalse(scope.is_activity_permitted("credential_attacks"))


if __name__ == "__main__":
    unittest.main()
