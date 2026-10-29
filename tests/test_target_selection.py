"""
Unit tests for target isolation, single target selection guarantee, and state handling.
"""

import unittest
from unittest.mock import patch

from ice_recon.cli import LabApplication


class TestTargetSelection(unittest.TestCase):
    def setUp(self):
        self.app = LabApplication()

    def test_initial_state_has_no_active_target(self):
        """Ensure no target is pre-selected and no execution occurs upon startup."""
        self.assertIsNone(self.app.active_domain)
        self.assertIsNone(self.app.active_scope)

    def test_single_target_selection(self):
        """Simulate user selecting option 1 (fortunityacademy.com)."""
        with patch("ice_recon.cli.prompt_choice", return_value="1"):
            target = self.app.select_target_menu()
            self.assertEqual(target, "fortunityacademy.com")
            # Ensure target is not a list or wildcard
            self.assertIsInstance(target, str)

    def test_exit_selection(self):
        """Simulate user selecting option 0 (Exit)."""
        with patch("ice_recon.cli.prompt_choice", return_value="0"):
            target = self.app.select_target_menu()
            self.assertIsNone(target)

    def test_target_switching_clears_active_target(self):
        """Verify that choosing 'Change target' (11) resets the active target."""
        self.app.active_domain = "growbrite.in"
        self.app.active_scope = self.app.scope_manager.get_target_scope("growbrite.in")

        # Simulate user choosing option 11
        with patch("ice_recon.cli.prompt_choice", return_value="11"):
            should_switch = self.app.target_activity_loop()
            self.assertTrue(should_switch)
            self.assertIsNone(self.app.active_domain)
            self.assertIsNone(self.app.active_scope)


if __name__ == "__main__":
    unittest.main()
