"""
Unit tests for all individual reconnaissance modules using deterministic mock responses.
Ensures modules parse outputs correctly, handle errors gracefully, and enforce scope rules offline.
"""

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from ice_recon.evidence import EvidenceManager
from ice_recon.modules.baseline import BaselineReconModule
from ice_recon.modules.crt_sh import CrtShModule
from ice_recon.modules.dns_recon import DnsReconModule
from ice_recon.modules.http_headers import HttpHeadersModule
from ice_recon.modules.robots_sitemap import RobotsSitemapModule
from ice_recon.modules.subdomains import SubdomainsModule
from ice_recon.modules.tech_detect import TechDetectModule
from ice_recon.modules.tls_cert import TlsCertModule
from ice_recon.modules.whois_rdap import WhoisRdapModule
from ice_recon.scope import ScopeManager


class TestReconModules(unittest.TestCase):
    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp())
        self.evidence_mgr = EvidenceManager(base_evidence_dir=self.temp_dir)
        self.scope_mgr = ScopeManager()
        self.domain = "fortunityacademy.com"
        self.scope = self.scope_mgr.get_target_scope(self.domain)
        self.session = self.evidence_mgr.create_run_session(self.domain, self.scope.scope_reference)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_dns_recon_parsing(self):
        """Test DNS module parses dig outputs and infers Cloudflare / Google Workspace."""
        mod = DnsReconModule()
        
        def fake_run_command_safe(args, timeout=8):
            rtype = args[4]
            if rtype == "A":
                return 0, f"{self.domain}. 300 IN A 104.21.45.67\n", ""
            elif rtype == "NS":
                return 0, f"{self.domain}. 86400 IN NS iris.ns.cloudflare.com.\n{self.domain}. 86400 IN NS theo.ns.cloudflare.com.\n", ""
            elif rtype == "MX":
                return 0, f"{self.domain}. 3600 IN MX 1 aspmx.l.google.com.\n", ""
            elif rtype == "TXT":
                return 0, f'{self.domain}. 300 IN TXT "v=spf1 include:_spf.google.com ~all"\n', ""
            return 0, "", ""

        with patch.object(mod, "run_command_safe", side_effect=fake_run_command_safe):
            res = mod.execute(self.domain, self.scope, self.session)
            self.assertEqual(res.status, "success")
            self.assertEqual(res.key_data["detected_dns_provider"], "Cloudflare")
            self.assertEqual(res.key_data["detected_mail_provider"], "Google Workspace / Gmail")
            self.assertTrue(res.key_data["spf_configured"])
            self.assertTrue((self.session.run_dir / "dns_recon_raw.txt").exists())

    def test_whois_rdap_parsing(self):
        """Test WHOIS parsing of registrar, dates, and privacy detection."""
        mod = WhoisRdapModule()
        fake_whois = (
            "Domain Name: FORTUNITYACADEMY.COM\n"
            "Registrar: GoDaddy.com, LLC\n"
            "Creation Date: 2021-03-15T10:00:00Z\n"
            "Registry Expiry Date: 2027-03-15T10:00:00Z\n"
            "Domain Status: clientTransferProhibited\n"
            "Registrant Organization: Domains By Proxy, LLC (Privacy)\n"
        )
        with patch.object(mod, "run_command_safe", return_value=(0, fake_whois, "")):
            res = mod.execute(self.domain, self.scope, self.session)
            self.assertEqual(res.status, "success")
            self.assertEqual(res.key_data["registrar"], "GoDaddy.com, LLC")
            self.assertEqual(res.key_data["creation_date"], "2021-03-15T10:00:00Z")
            self.assertTrue(res.key_data["privacy_detected"])
            self.assertTrue((self.session.run_dir / "whois_rdap_raw.txt").exists())

    def test_http_headers_and_security_audit(self):
        """Test HTTP headers parsing, redirect chain, and defensive headers detection."""
        mod = HttpHeadersModule()
        fake_curl_out = (
            "HTTP/1.1 301 Moved Permanently\r\n"
            "Location: https://fortunityacademy.com/\r\n"
            "Server: cloudflare\r\n\r\n"
            "HTTP/2 200\r\n"
            "Server: cloudflare\r\n"
            "cf-ray: 88a1b2c3d4e5f6-BOM\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "X-Frame-Options: SAMEORIGIN\r\n"
        )
        with patch.object(mod, "run_command_safe", return_value=(0, fake_curl_out, "")):
            res = mod.execute(self.domain, self.scope, self.session)
            self.assertEqual(res.status, "success")
            self.assertEqual(res.key_data["server_banner"], "cloudflare")
            self.assertEqual(res.key_data["detected_cdn"], "Cloudflare Edge Reverse Proxy")
            self.assertIn("X-Frame-Options", res.key_data["security_headers_present"])
            self.assertIn("Strict-Transport-Security", res.key_data["security_headers_missing"])

    def test_robots_sitemap_sensitive_discovery(self):
        """Test robots.txt discovery of sensitive administrative endpoints."""
        mod = RobotsSitemapModule()
        fake_robots = (
            "User-agent: *\n"
            "Disallow: /wp-admin/\n"
            "Disallow: /secret-portal/\n"
            "Disallow: /public-articles/\n"
            "Sitemap: https://fortunityacademy.com/sitemap.xml\n"
        )
        fake_sitemap = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
            '  <url><loc>https://fortunityacademy.com/</loc></url>\n'
            '  <url><loc>https://fortunityacademy.com/about</loc></url>\n'
            '</urlset>'
        )

        def fake_http_get(url, timeout=10):
            if "robots.txt" in url:
                return 200, {}, fake_robots, url
            elif "sitemap.xml" in url:
                return 200, {}, fake_sitemap, url
            return 404, {}, "", url

        with patch.object(mod, "safe_http_get", side_effect=fake_http_get):
            res = mod.execute(self.domain, self.scope, self.session)
            self.assertEqual(res.status, "success")
            self.assertIn("/wp-admin/", res.key_data["sensitive_disallowed"])
            self.assertIn("/secret-portal/", res.key_data["sensitive_disallowed"])
            self.assertEqual(res.key_data["sitemap_urls_count"], 2)

    def test_crt_sh_passive_subdomains(self):
        """Test crt.sh parsing and extraction of passive subdomains."""
        mod = CrtShModule()
        fake_crt_json = json.dumps([
            {
                "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
                "name_value": f"www.{self.domain}\n{self.domain}",
                "entry_timestamp": "2026-01-10T12:00:00"
            },
            {
                "issuer_name": "C=US, O=Cloudflare, Inc., CN=Cloudflare Inc ECC CA-3",
                "name_value": f"portal.{self.domain}\nmail.{self.domain}",
                "entry_timestamp": "2026-02-15T15:30:00"
            }
        ])

        with patch.object(mod, "safe_http_get", return_value=(200, {}, fake_crt_json, "url")):
            res = mod.execute(self.domain, self.scope, self.session)
            self.assertEqual(res.status, "success")
            self.assertEqual(res.key_data["total_records"], 2)
            self.assertIn(f"www.{self.domain}", res.key_data["discovered_subdomains"])
            self.assertIn(f"portal.{self.domain}", res.key_data["discovered_subdomains"])
            self.assertIn(f"mail.{self.domain}", res.key_data["discovered_subdomains"])

    def test_tech_detect_signatures(self):
        """Test technology detection identifying WordPress, PHP, and Nginx."""
        mod = TechDetectModule()
        headers = {
            "server": "nginx/1.24.0",
            "set-cookie": "PHPSESSID=abcdef123456789; path=/",
            "x-powered-by": "PHP/8.2.1"
        }
        body = (
            '<!DOCTYPE html><html><head>'
            '<meta name="generator" content="WordPress 6.4.3" />'
            '<link rel="stylesheet" href="/wp-content/themes/custom/style.css" />'
            '<script src="https://www.googletagmanager.com/gtm.js?id=GTM-12345"></script>'
            '</head><body><div class="container row col-md-6">Content</div></body></html>'
        )

        with patch.object(mod, "safe_http_get", return_value=(200, headers, body, f"https://{self.domain}")):
            res = mod.execute(self.domain, self.scope, self.session)
            self.assertEqual(res.status, "success")
            techs = res.key_data["detected_technologies"]
            self.assertIn("WordPress", techs)
            self.assertIn("PHP", techs)
            self.assertIn("nginx/1.24.0", techs)
            self.assertIn("Google Analytics / Tag Manager", techs)
            self.assertIn("Bootstrap", techs)

    def test_subdomains_scope_labeling(self):
        """Test that subdomains module properly labels approved vs excluded vs unconfirmed."""
        mod = SubdomainsModule()
        # Scope has approved_hostnames: [fortunityacademy.com, www.fortunityacademy.com]
        # excluded_hosts: [admin.fortunityacademy.com, portal.fortunityacademy.com, ...]
        fake_crt_json = json.dumps([
            {
                "issuer_name": "C=US, O=Let's Encrypt",
                "name_value": f"www.{self.domain}\nadmin.{self.domain}\nnewunconfirmed.{self.domain}"
            }
        ])

        with patch.object(mod, "safe_http_get", return_value=(200, {}, fake_crt_json, "url")):
            res = mod.execute(self.domain, self.scope, self.session)
            self.assertEqual(res.status, "success")
            self.assertIn(f"www.{self.domain}", res.key_data["approved_subdomains"])
            self.assertIn(f"admin.{self.domain}", res.key_data["excluded_subdomains"])
            self.assertIn(f"newunconfirmed.{self.domain}", res.key_data["unconfirmed_subdomains"])


if __name__ == "__main__":
    unittest.main()
