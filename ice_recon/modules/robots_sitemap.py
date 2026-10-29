"""
Module 4: robots.txt and sitemap.xml Analysis for ICE Institute Footprinting Lab.
Discovers advisory crawling directives, sensitive endpoint disclosures, disallowed directories,
and indexed resource locations.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple

from ice_recon.evidence import RunSession
from ice_recon.modules.base import BaseReconModule, ReconResult
from ice_recon.scope import TargetScope

SENSITIVE_PATH_KEYWORDS = [
    "admin", "login", "portal", "dashboard", "cpanel", "wp-admin", "secret",
    "backup", "config", "private", "staging", "test", "dev", "api", "v1", "v2",
    "internal", "auth", "uploads", "database", "sql", "git"
]


class RobotsSitemapModule(BaseReconModule):
    key = "robots_sitemap"
    name = "robots.txt and Sitemap Analysis"
    description = "Parses robots.txt and sitemap.xml to identify exposed endpoints and site structure."
    required_binaries = []

    def execute(self, domain: str, scope: TargetScope, session: RunSession) -> ReconResult:
        commands_run: List[str] = []
        raw_output_parts: List[str] = []
        limitations: List[str] = []
        verified_obs: List[Tuple[str, str]] = []
        inferred_intel: List[str] = []

        disallowed_paths: List[str] = []
        allowed_paths: List[str] = []
        sitemaps_declared: List[str] = []
        sensitive_disallowed: List[str] = []
        sitemap_urls_discovered: List[str] = []

        # 1. Fetch robots.txt
        robots_url = f"https://{domain}/robots.txt"
        commands_run.append(f"HTTP GET: {robots_url}")
        code, headers, body, _ = self.safe_http_get(robots_url, timeout=10)

        # Fallback to HTTP if HTTPS failed
        if code != 200:
            robots_url_http = f"http://{domain}/robots.txt"
            commands_run.append(f"HTTP GET: {robots_url_http}")
            code_http, headers_http, body_http, _ = self.safe_http_get(robots_url_http, timeout=8)
            if code_http == 200:
                code, headers, body, robots_url = code_http, headers_http, body_http, robots_url_http

        raw_output_parts.append(f"=== [ robots.txt from {robots_url} (HTTP {code}) ] ===")
        if code == 200 and body.strip():
            raw_output_parts.append(body.strip())
            
            # Parse directives
            current_ua = "*"
            for line in body.splitlines():
                line_clean = line.strip()
                if not line_clean or line_clean.startswith("#"):
                    continue
                if ":" in line_clean:
                    key, val = line_clean.split(":", 1)
                    key = key.strip().lower()
                    val = val.strip()
                    if key == "user-agent":
                        current_ua = val
                    elif key == "disallow":
                        if val and val not in disallowed_paths:
                            disallowed_paths.append(val)
                            # Check for sensitive keywords
                            if any(k in val.lower() for k in SENSITIVE_PATH_KEYWORDS):
                                sensitive_disallowed.append(val)
                    elif key == "allow":
                        if val and val not in allowed_paths:
                            allowed_paths.append(val)
                    elif key == "sitemap":
                        if val and val not in sitemaps_declared:
                            sitemaps_declared.append(val)
        else:
            raw_output_parts.append(f"(No robots.txt found or returned HTTP {code})")
            limitations.append(f"robots.txt returned HTTP {code} (not found or inaccessible)")

        # 2. Fetch sitemap.xml
        target_sitemaps = list(sitemaps_declared)
        if not target_sitemaps:
            target_sitemaps.append(f"https://{domain}/sitemap.xml")

        for sitemap_url in target_sitemaps[:2]:  # Check up to 2 sitemaps to prevent rate-limit flooding
            commands_run.append(f"HTTP GET: {sitemap_url}")
            s_code, s_headers, s_body, _ = self.safe_http_get(sitemap_url, timeout=10)
            raw_output_parts.append(f"\n=== [ sitemap.xml from {sitemap_url} (HTTP {s_code}) ] ===")
            
            if s_code == 200 and s_body.strip():
                raw_output_parts.append(s_body[:30000])  # limit raw size
                try:
                    # Strip namespace for simplified parsing
                    cleaned_xml = re.sub(r'\sxmlns="[^"]+"', '', s_body, count=1)
                    root = ET.fromstring(cleaned_xml)
                    # Look for <loc> tags
                    for loc in root.iter("loc"):
                        if loc.text and loc.text.strip():
                            u = loc.text.strip()
                            if u not in sitemap_urls_discovered:
                                sitemap_urls_discovered.append(u)
                except Exception as e:
                    limitations.append(f"Sitemap XML parsing warning ({sitemap_url}): {e}")
            else:
                raw_output_parts.append(f"(sitemap returned HTTP {s_code})")
                limitations.append(f"Sitemap '{sitemap_url}' returned HTTP {s_code}")

        # Assemble observations
        verified_obs.append(("robots.txt Status", f"HTTP {code} ({len(disallowed_paths)} disallow rules)"))
        if disallowed_paths:
            verified_obs.append(("Disallowed Endpoints Sample", ", ".join(disallowed_paths[:6])))
        if sitemaps_declared:
            verified_obs.append(("Declared Sitemaps", ", ".join(sitemaps_declared)))
        verified_obs.append(("Sitemap Indexing Discovery", f"Extracted {len(sitemap_urls_discovered)} indexed URLs"))

        # Infer intelligence
        if sensitive_disallowed:
            inferred_intel.append(
                f"Information Disclosure Warning: robots.txt lists potentially sensitive application endpoints: "
                f"{', '.join(sensitive_disallowed[:5])}. Attackers review these to map hidden administrative interfaces."
            )
        else:
            inferred_intel.append("No sensitive administrative keywords detected in robots.txt disallow rules.")

        if sitemap_urls_discovered:
            inferred_intel.append(
                f"Site Architecture: Sitemap exposes {len(sitemap_urls_discovered)} public endpoints, "
                f"aiding content structure mapping without active web crawling."
            )

        interpretation_lines = [
            f"robots.txt & sitemap.xml Analysis for '{domain}':",
            f"1. Advisory Crawl Policy: robots.txt contains {len(disallowed_paths)} disallow directives.",
            f"2. Sensitive Endpoints Disclosed: {len(sensitive_disallowed)} paths match administrative patterns.",
            f"3. Architecture & Sitemaps: {len(sitemaps_declared)} sitemap(s) declared; {len(sitemap_urls_discovered)} endpoints cataloged.",
            f"4. Security Notice: robots.txt is NOT an access control mechanism. Disallowing does not protect an endpoint from direct access."
        ]
        interpretation = "\n".join(interpretation_lines)

        full_raw_text = "\n".join(raw_output_parts)
        evidence_file = session.save_artifact(
            filename="robots_sitemap_raw.txt",
            content=full_raw_text,
            activity=self.name,
            command="; ".join(commands_run),
            notes=f"robots.txt and sitemap.xml analysis for {domain}"
        )

        status = "success" if (code == 200 or len(sitemap_urls_discovered) > 0) else "partial"
        summary = (
            f"robots.txt HTTP {code} ({len(disallowed_paths)} disallows, {len(sensitive_disallowed)} sensitive) | "
            f"Sitemap URLs: {len(sitemap_urls_discovered)}"
        )

        return ReconResult(
            module_key=self.key,
            module_name=self.name,
            target_domain=domain,
            status=status,
            commands_run=commands_run,
            raw_output=full_raw_text,
            summary=summary,
            key_data={
                "robots_http_code": code,
                "disallowed_paths": disallowed_paths,
                "sensitive_disallowed": sensitive_disallowed,
                "sitemaps_declared": sitemaps_declared,
                "sitemap_urls_count": len(sitemap_urls_discovered),
                "sitemap_sample_urls": sitemap_urls_discovered[:10]
            },
            verified_observations=verified_obs,
            inferred_intelligence=inferred_intel,
            interpretation=interpretation,
            limitations_errors=limitations,
            evidence_filename=evidence_file.name,
            confidence="Verified Observation (Public Web Text)"
        )
