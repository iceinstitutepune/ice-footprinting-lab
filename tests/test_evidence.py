"""
Unit tests for evidence directory structure, artifact storage, and manifest integrity.
"""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from ice_recon.evidence import EvidenceManager


class TestEvidenceManagement(unittest.TestCase):
    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp())
        self.evidence_mgr = EvidenceManager(base_evidence_dir=self.temp_dir)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_run_session_directory_structure(self):
        """Verify evidence is saved under evidence/<domain>/<timestamp>/."""
        domain = "iceinstitute.in"
        session = self.evidence_mgr.create_run_session(domain, "ICE-SCOPE-2026-II05")

        self.assertTrue(session.run_dir.exists())
        self.assertEqual(session.run_dir.parent.name, domain)
        self.assertIn(session.timestamp_slug, session.run_dir.name)

        # Manifest must exist
        manifest_file = session.run_dir / "manifest.json"
        self.assertTrue(manifest_file.exists())
        with open(manifest_file, "r") as f:
            data = json.load(f)
            self.assertEqual(data["target"], domain)
            self.assertEqual(data["scope_reference"], "ICE-SCOPE-2026-II05")

    def test_save_artifact_and_traversal_defense(self):
        """Ensure artifacts are written safely without directory traversal."""
        domain = "jamaliunited.com"
        session = self.evidence_mgr.create_run_session(domain, "ICE-SCOPE-2026-JU03")

        # Attempt to save artifact with traversal path
        malicious_filename = "../../../traversal_artifact.txt"
        saved_path = session.save_artifact(
            filename=malicious_filename,
            content="Sample evidence payload",
            activity="DNS Recon",
            command="dig jamaliunited.com"
        )

        # File must be contained inside session run directory
        self.assertEqual(saved_path.parent, session.run_dir)
        self.assertEqual(saved_path.name, "traversal_artifact.txt")
        self.assertTrue(saved_path.exists())

        # Check content
        with open(saved_path, "r") as f:
            self.assertEqual(f.read(), "Sample evidence payload")

        # Verify manifest update
        manifest_file = session.run_dir / "manifest.json"
        with open(manifest_file, "r") as f:
            manifest = json.load(f)
            self.assertEqual(len(manifest["artifacts"]), 1)
            self.assertEqual(manifest["artifacts"][0]["filename"], "traversal_artifact.txt")


if __name__ == "__main__":
    unittest.main()
