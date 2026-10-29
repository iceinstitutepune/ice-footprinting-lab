"""
Unit tests for domain syntax validation, shell injection prevention, and subprocess safety.
"""

import subprocess
import unittest

from ice_recon.modules.base import BaseReconModule
from ice_recon.scope import InvalidDomainError, ScopeManager


class DummyModule(BaseReconModule):
    key = "dummy"
    name = "Dummy Test Module"

    def execute(self, domain, scope, session):
        pass


class TestInputValidationAndInjectionDefense(unittest.TestCase):
    def test_valid_domain_syntax(self):
        valid_domains = [
            "fortunityacademy.com",
            "growbrite.in",
            "jamaliunited.com",
            "asquareclasses.com",
            "iceinstitute.in",
            "sub.domain.example.com",
            "a-b-c.co.uk"
        ]
        for d in valid_domains:
            validated = ScopeManager.validate_domain_syntax(d)
            self.assertEqual(validated, d.lower())

    def test_shell_injection_payloads_rejected(self):
        """Ensure dangerous shell metacharacters and command injection payloads are rejected."""
        malicious_inputs = [
            "iceinstitute.in; rm -rf /",
            "iceinstitute.in && cat /etc/passwd",
            "iceinstitute.in | id",
            "`id`.iceinstitute.in",
            "$(whoami).iceinstitute.in",
            "iceinstitute.in\nid",
            "iceinstitute.in\r\nid",
            "iceinstitute.in' OR '1'='1",
            "iceinstitute.in\" --",
            "../../etc/passwd",
            "iceinstitute.in/test",
            "iceinstitute.in\\test",
            "iceinstitute.in;curl evil.com",
            "iceinstitute.in\x00malicious",
            "   ",
            "",
            "-iceinstitute.in",
            "iceinstitute..in"
        ]
        for payload in malicious_inputs:
            with self.assertRaises(InvalidDomainError, msg=f"Payload was not rejected: {payload}"):
                ScopeManager.validate_domain_syntax(payload)

    def test_subprocess_array_safety(self):
        """
        Verify that run_command_safe uses argument arrays and does not expand shell metacharacters.
        Even if an argument contains shell symbols, shell=False prevents execution.
        """
        mod = DummyModule()
        # Attempt to run echo with a command separator
        ret, stdout, stderr = mod.run_command_safe(["echo", "safe; id && whoami"])
        self.assertEqual(ret, 0)
        # Output should literally contain the string, NOT the output of id or whoami
        self.assertIn("safe; id && whoami", stdout)
        self.assertNotIn("uid=", stdout)


if __name__ == "__main__":
    unittest.main()
