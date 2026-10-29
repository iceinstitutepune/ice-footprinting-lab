"""
Module 7: Website Technology Identification for ICE Institute Footprinting Lab.
Passively identifies web servers, CMS platforms, frontend frameworks, programming languages,
and third-party analytics from observable HTTP response headers, cookies, and HTML structures.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set, Tuple

from ice_recon.evidence import RunSession
from ice_recon.modules.base import BaseReconModule, ReconResult
from ice_recon.scope import TargetScope

TECH_SIGNATURES = {
    # CMS / Platforms
    "WordPress": {
        "type": "Content Management System (CMS)",
        "headers": {},
        "body_patterns": [r"wp-content/", r"wp-includes/", r'<meta name="generator" content="WordPress'],
        "confidence": "High (Signature in HTML markup)"
    },
    "Joomla": {
        "type": "Content Management System (CMS)",
        "headers": {},
        "body_patterns": [r'<meta name="generator" content="Joomla!', r"/media/system/js/"],
        "confidence": "High (Signature in HTML markup)"
    },
    "Drupal": {
        "type": "Content Management System (CMS)",
        "headers": {"x-generator": "drupal", "x-drupal-cache": ""},
        "body_patterns": [r'Drupal\.settings', r'<meta name="Generator" content="Drupal'],
        "confidence": "High"
    },
    "Shopify": {
        "type": "E-Commerce Platform",
        "headers": {"x-shopid": "", "cf-ray": ""},
        "body_patterns": [r"cdn\.shopify\.com", r"Shopify\.theme"],
        "confidence": "High"
    },
    "Wix": {
        "type": "Website Builder / Cloud Hosting",
        "headers": {"x-wix-request-id": ""},
        "body_patterns": [r"wix-warmup-data", r"_wix_browser_"],
        "confidence": "High"
    },
    "Elementor": {
        "type": "WordPress Page Builder",
        "headers": {},
        "body_patterns": [r"elementor-widget", r"/plugins/elementor/"],
        "confidence": "High"
    },
    "WooCommerce": {
        "type": "E-Commerce Plugin",
        "headers": {},
        "body_patterns": [r"woocommerce-layout", r"/plugins/woocommerce/"],
        "confidence": "High"
    },

    # Frontend Libraries & Frameworks
    "Bootstrap": {
        "type": "CSS / UI Framework",
        "headers": {},
        "body_patterns": [r"bootstrap(?:\.min)?\.(?:css|js)", r'class="[^"]*\b(?:container|row|col-md-|btn-primary)\b'],
        "confidence": "Moderate (CSS classes and asset filenames)"
    },
    "Tailwind CSS": {
        "type": "CSS Framework",
        "headers": {},
        "body_patterns": [r'class="[^"]*\b(?:flex|grid|hidden|bg-|text-|p-|m-)\b'],
        "confidence": "Low-Moderate (Utility class patterns)"
    },
    "jQuery": {
        "type": "JavaScript Library",
        "headers": {},
        "body_patterns": [r"jquery(?:\.min)?\.js", r"/jquery/"],
        "confidence": "High (Script file reference)"
    },
    "React": {
        "type": "JavaScript UI Library",
        "headers": {},
        "body_patterns": [r"react(?:\.production)?\.min\.js", r"__reactFiber", r"data-reactroot"],
        "confidence": "High"
    },
    "Vue.js": {
        "type": "JavaScript Framework",
        "headers": {},
        "body_patterns": [r"vue(?:\.min)?\.js", r"data-v-"],
        "confidence": "High"
    },
    "Next.js": {
        "type": "React Application Framework",
        "headers": {"x-powered-by": "next.js"},
        "body_patterns": [r"/_next/static/", r'<div id="__next">'],
        "confidence": "High"
    },

    # Analytics & Trackers
    "Google Analytics / Tag Manager": {
        "type": "Analytics / Tag Management",
        "headers": {},
        "body_patterns": [r"googletagmanager\.com/gtm\.js", r"google-analytics\.com/analytics\.js", r"gtag\("],
        "confidence": "High"
    },
    "Meta Pixel / Facebook": {
        "type": "Social Tracking Pixel",
        "headers": {},
        "body_patterns": [r"connect\.facebook\.net/[^/]+/fbevents\.js", r"fbq\("],
        "confidence": "High"
    },
    "Google reCAPTCHA": {
        "type": "Bot Mitigation / CAPTCHA",
        "headers": {},
        "body_patterns": [r"google\.com/recaptcha", r"grecaptcha"],
        "confidence": "High"
    },
    "Font Awesome": {
        "type": "Icon Font Kit",
        "headers": {},
        "body_patterns": [r"font-awesome", r"fontawesome"],
        "confidence": "High"
    }
}

COOKIE_SIGNATURES = {
    "PHPSESSID": ("PHP", "Backend Language / Session Cookie"),
    "JSESSIONID": ("Java / Tomcat / Spring", "Backend Java Servlet Container"),
    "ASPSESSIONID": ("ASP.NET / IIS", "Microsoft Web Framework"),
    "ASP.NET_SessionId": ("ASP.NET / IIS", "Microsoft Web Framework"),
    "connect.sid": ("Node.js / Express", "Node.js Session Cookie"),
    "csrftoken": ("Django / Python", "Python Web Framework CSRF Token"),
    "laravel_session": ("Laravel / PHP", "PHP Web Framework"),
    "XSRF-TOKEN": ("SPA Framework (Laravel/Angular/Spring)", "CSRF Token Header")
}


class TechDetectModule(BaseReconModule):
    key = "tech_detect"
    name = "Website Technology Identification"
    description = "Passively fingerprints web servers, CMS frameworks, scripts, and libraries."
    required_binaries = []

    def execute(self, domain: str, scope: TargetScope, session: RunSession) -> ReconResult:
        commands_run: List[str] = []
        raw_output_parts: List[str] = []
        limitations: List[str] = []
        verified_obs: List[Tuple[str, str]] = []
        inferred_intel: List[str] = []

        detected_technologies: Dict[str, Dict[str, Any]] = {}

        # Fetch landing page
        url = f"https://{domain}"
        commands_run.append(f"HTTP GET: {url}")
        code, headers, body, final_url = self.safe_http_get(url, timeout=12)

        if code != 200:
            url_http = f"http://{domain}"
            commands_run.append(f"HTTP GET: {url_http}")
            code_h, headers_h, body_h, final_url_h = self.safe_http_get(url_http, timeout=10)
            if code_h > 0:
                code, headers, body, final_url = code_h, headers_h, body_h, final_url_h

        raw_output_parts.append(f"=== [ Target Landing Page: {final_url} (HTTP {code}) ] ===")
        raw_output_parts.append("Response Headers:")
        for k, v in headers.items():
            raw_output_parts.append(f"  {k}: {v}")
        raw_output_parts.append("\nHTML Body Snippet (First 1500 chars):")
        raw_output_parts.append(body[:1500] if body else "(Empty Body)")

        # 1. Inspect Server and X-Powered-By Headers (Verified Observations)
        server_hdr = headers.get("server")
        if server_hdr:
            verified_obs.append(("Web Server Banner", server_hdr))
            detected_technologies[server_hdr] = {
                "type": "Web Server / Reverse Proxy",
                "evidence": f"Header 'Server: {server_hdr}'",
                "confidence": "Verified (Server Header)"
            }

        powered_hdr = headers.get("x-powered-by")
        if powered_hdr:
            verified_obs.append(("X-Powered-By Header", powered_hdr))
            detected_technologies[powered_hdr] = {
                "type": "Application Runtime / Backend",
                "evidence": f"Header 'X-Powered-By: {powered_hdr}'",
                "confidence": "Verified (Application Header)"
            }

        # 2. Inspect Cookies
        set_cookie = headers.get("set-cookie", "")
        if set_cookie:
            for cookie_name, (tech_name, tech_role) in COOKIE_SIGNATURES.items():
                if cookie_name.lower() in set_cookie.lower():
                    detected_technologies[tech_name] = {
                        "type": tech_role,
                        "evidence": f"Cookie name '{cookie_name}' in Set-Cookie header",
                        "confidence": "High (Session Cookie Signature)"
                    }
                    verified_obs.append((f"Cookie Technology ({cookie_name})", tech_name))

        # 3. Inspect HTML generator meta tags
        meta_gen_match = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', body, re.IGNORECASE)
        if not meta_gen_match:
            meta_gen_match = re.search(r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+name=["\']generator["\']', body, re.IGNORECASE)
        if meta_gen_match:
            gen_val = meta_gen_match.group(1).strip()
            verified_obs.append(("HTML Generator Meta Tag", gen_val))
            detected_technologies[gen_val] = {
                "type": "CMS / Generator Meta",
                "evidence": f'<meta name="generator" content="{gen_val}">',
                "confidence": "Verified (Declared in HTML markup)"
            }

        # 4. Pattern matching across body for CMS, frameworks, and analytics
        for tech, details in TECH_SIGNATURES.items():
            matched_pattern = None
            # Check headers
            for h_key, h_val in details["headers"].items():
                if h_key in headers:
                    if not h_val or h_val.lower() in headers[h_key].lower():
                        matched_pattern = f"Header {h_key}: {headers[h_key]}"
                        break
            # Check body patterns
            if not matched_pattern and body:
                for pattern in details["body_patterns"]:
                    if re.search(pattern, body, re.IGNORECASE):
                        matched_pattern = f"HTML markup pattern '{pattern}'"
                        break

            if matched_pattern:
                detected_technologies[tech] = {
                    "type": details["type"],
                    "evidence": matched_pattern,
                    "confidence": details["confidence"]
                }

        # Separate verified vs inferred
        for tech, det in detected_technologies.items():
            conf = det.get("confidence", "Moderate")
            if "Verified" in conf:
                # Already captured
                pass
            else:
                inferred_intel.append(f"Inferred Technology: {tech} ({det['type']}) — Found via {det['evidence']}.")

        interpretation_lines = [
            f"Passive Website Technology Fingerprinting for '{domain}':",
            f"1. Identified Technologies: {len(detected_technologies)} component(s) recognized.",
            f"2. Server / Edge: {server_hdr or 'Masked / Hidden'}.",
            f"3. CMS / Frameworks: {', '.join([t for t, d in detected_technologies.items() if 'CMS' in d['type'] or 'Framework' in d['type']]) or 'No standard CMS recognized'}.",
            f"4. Analytical Note: Passive fingerprinting identifies technologies from publicly served HTML and HTTP responses without invoking active vulnerability scanners."
        ]
        interpretation = "\n".join(interpretation_lines)

        full_raw_text = "\n".join(raw_output_parts)
        evidence_file = session.save_artifact(
            filename="technology_fingerprints_raw.txt",
            content=full_raw_text,
            activity=self.name,
            command="; ".join(commands_run),
            notes=f"Passive technology fingerprint analysis for {domain}"
        )

        status = "success" if detected_technologies else "partial"
        tech_list_str = ", ".join(list(detected_technologies.keys())[:5]) or "None confirmed"
        summary = f"Detected {len(detected_technologies)} technologies: {tech_list_str}"

        return ReconResult(
            module_key=self.key,
            module_name=self.name,
            target_domain=domain,
            status=status,
            commands_run=commands_run,
            raw_output=full_raw_text,
            summary=summary,
            key_data={
                "detected_technologies": detected_technologies,
                "server_banner": server_hdr,
                "powered_by": powered_hdr,
                "generator_meta": meta_gen_match.group(1) if meta_gen_match else None
            },
            verified_observations=verified_obs,
            inferred_intelligence=inferred_intel,
            interpretation=interpretation,
            limitations_errors=limitations,
            evidence_filename=evidence_file.name,
            confidence="Verified Observations (Banners/Meta) & High Inferred (Markup Patterns)"
        )
