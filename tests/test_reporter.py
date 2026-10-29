"""
Unit tests for automated markdown report generation, section completeness, and formatting.
"""

import shutil
import tempfile
import unittest
from pathlib import Path

from ice_recon.reporter import ReportGenerator


class TestReportGenerator(unittest.TestCase):
    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp())
        self.reporter = ReportGenerator(base_reports_dir=self.temp_dir)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_report_generation_structure_and_completeness(self):
        domain = "asquareclasses.com"
        target_name = "Asquare Classes"
        scope_ref = "ICE-SCOPE-2026-AC04"
        ts_slug = "20261029_120000Z"
        ts_iso = "2026-10-29T12:00:00Z"

        activities = [
            {
                "name": "DNS Reconnaissance",
                "status": "Success",
                "summary": "Found 1 A record, 2 NS records.",
                "evidence_file": "dns_recon_raw.txt",
                "method": "dig +noall +answer asquareclasses.com",
                "confidence": "Verified Observation (DNS wire data)",
                "interpretation": "DNS resolved cleanly to hosting infrastructure.",
                "key_data": {"A_records": ["192.0.2.1"], "NS_records": ["ns1.host.com"]},
                "inferred": "DNS Provider: Cloudflare"
            },
            {
                "name": "HTTP Headers and Redirects",
                "status": "Success",
                "summary": "Redirect HTTP -> HTTPS. Missing HSTS.",
                "evidence_file": "http_headers_raw.txt",
                "method": "curl -sI -L asquareclasses.com",
                "confidence": "Verified Observation (HTTP Wire Data)",
                "interpretation": "Redirects to secure HTTPS endpoint.",
                "key_data": {"server": "nginx"},
                "inferred": "Missing defensive HSTS header"
            }
        ]

        limitations = ["crt.sh returned temporary HTTP 504 gateway timeout"]
        evidence_files = [
            {
                "filename": "dns_recon_raw.txt",
                "activity": "DNS Reconnaissance",
                "bytes": 1024,
                "command": "dig asquareclasses.com"
            }
        ]

        report_path = self.reporter.generate_report(
            domain=domain,
            target_name=target_name,
            scope_reference=scope_ref,
            timestamp_slug=ts_slug,
            timestamp_iso=ts_iso,
            activities_executed=activities,
            limitations_and_errors=limitations,
            evidence_files=evidence_files,
            notes="Educational test target"
        )

        self.assertTrue(report_path.exists())
        self.assertEqual(report_path.name, f"footprinting-report-{domain}-{ts_slug}.md")

        content = report_path.read_text(encoding="utf-8")

        # Verify mandatory sections
        self.assertIn("ICE INSTITUTE — RECONNAISSANCE & FOOTPRINTING REPORT", content)
        self.assertIn(f"`{domain}`", content)
        self.assertIn(f"`{scope_ref}`", content)
        self.assertIn(f"`{ts_iso}`", content)
        self.assertIn("## 1. Engagement & Target Information", content)
        self.assertIn("## 2. Scope & Rules of Engagement Verification", content)
        self.assertIn("## 3. Summary of Activities Executed", content)
        self.assertIn("## 4. Technical Findings by Module", content)
        self.assertIn("## 5. Limitations, Failures & Observations", content)
        self.assertIn("## 6. Defensive Hardening & Next Steps", content)
        self.assertIn("## 7. Evidence Manifest", content)

        # Verify findings details
        self.assertIn("DNS Reconnaissance", content)
        self.assertIn("Verified Observation (DNS wire data)", content)
        self.assertIn("crt.sh returned temporary HTTP 504", content)
        self.assertIn("dns_recon_raw.txt", content)


if __name__ == "__main__":
    unittest.main()
