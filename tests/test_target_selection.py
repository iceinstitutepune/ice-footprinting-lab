"""
Unit tests for target isolation, single target selection guarantee, and state handling.
"""

import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ice_recon.cli import LabApplication
from ice_recon.scope import CONFIG_DIR


class TestTargetSelection(unittest.TestCase):
    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp())
        shutil.copytree(CONFIG_DIR, self.temp_dir, dirs_exist_ok=True)
        self.app = LabApplication(config_dir=self.temp_dir)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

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

    def test_custom_target_addition_via_menu(self):
        """Simulate user selecting the option to add any custom target domain."""
        custom_key = str(len(self.app.scope_manager.allowlist) + 1)
        with patch("ice_recon.cli.prompt_choice", return_value=custom_key):
            with patch("builtins.input", return_value="customtarget.io"):
                target = self.app.select_target_menu()
                self.assertEqual(target, "customtarget.io")
                self.assertIn("customtarget.io", self.app.scope_manager.allowlist)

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
