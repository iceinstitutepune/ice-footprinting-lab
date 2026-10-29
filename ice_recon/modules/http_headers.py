"""
Module 3: HTTP Headers and Redirects Analysis for ICE Institute Footprinting Lab.
Inspects HTTP/HTTPS response headers, redirect hops, defensive security headers,
and cookie security flags using curl or Python HTTP clients.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from ice_recon.evidence import RunSession
from ice_recon.modules.base import BaseReconModule, ReconResult
from ice_recon.scope import TargetScope

SECURITY_HEADERS_DEF = {
    "Strict-Transport-Security": {
        "name": "HTTP Strict Transport Security (HSTS)",
        "purpose": "Forces browsers to only communicate over encrypted HTTPS connections.",
        "risk_if_missing": "Susceptible to SSL-stripping and downgrade Man-in-the-Middle (MitM) attacks."
    },
    "Content-Security-Policy": {
        "name": "Content Security Policy (CSP)",
        "purpose": "Restricts sources of executable scripts, stylesheets, and loaded resources.",
        "risk_if_missing": "Significantly higher susceptibility to Cross-Site Scripting (XSS) and data injection."
    },
    "X-Frame-Options": {
        "name": "X-Frame-Options",
        "purpose": "Controls whether the web page can be rendered inside a <frame>, <iframe>, or <object>.",
        "risk_if_missing": "Vulnerable to UI redressing and Clickjacking attacks."
    },
    "X-Content-Type-Options": {
        "name": "X-Content-Type-Options (nosniff)",
        "purpose": "Prevents browsers from MIME-sniffing a response away from declared content-type.",
        "risk_if_missing": "May allow malicious user-uploaded content to be executed as HTML/JavaScript."
    },
    "Referrer-Policy": {
        "name": "Referrer-Policy",
        "purpose": "Limits amount of referrer information sent with outbound requests.",
        "risk_if_missing": "Sensitive URL path parameters or tokens may leak to third-party domains."
    },
    "Permissions-Policy": {
        "name": "Permissions-Policy (Feature-Policy)",
        "purpose": "Disables browser features like camera, microphone, geolocation, and payment APIs.",
        "risk_if_missing": "Embedded third-party scripts could invoke sensitive browser hardware APIs."
    }
}


class HttpHeadersModule(BaseReconModule):
    key = "http_headers"
    name = "HTTP Headers and Redirects"
    description = "Examines response headers, redirect chains, and security header posture."
    required_binaries = ["curl"]

    def execute(self, domain: str, scope: TargetScope, session: RunSession) -> ReconResult:
        commands_run: List[str] = []
        raw_output_parts: List[str] = []
        limitations: List[str] = []
        has_curl, missing = self.check_dependencies()

        headers_by_url: List[Dict[str, Any]] = []
        redirect_chain: List[str] = []
        server_banner: Optional[str] = None
        powered_by: Optional[str] = None
        detected_cdn: Optional[str] = None

        initial_url = f"http://{domain}"

        if has_curl:
            cmd = ["curl", "-sI", "-L", "--max-redirs", "5", "--user-agent", self.user_agent, initial_url]
            cmd_str = f"curl -sI -L --max-redirs 5 -A '{self.user_agent}' {initial_url}"
            commands_run.append(cmd_str)
            ret, stdout, stderr = self.run_command_safe(cmd, timeout=12)

            raw_output_parts.append(f"=== [ HTTP Header & Redirect Chain for {initial_url} ] ===")
            raw_output_parts.append(f"Command: {cmd_str}\n")
            if ret == 0 and stdout.strip():
                raw_output_parts.append(stdout)
                # Split multiple HTTP blocks in redirect chain
                blocks = re.split(r"\r?\n\r?\n(?=HTTP/)", stdout.strip())
                for b in blocks:
                    lines = b.strip().splitlines()
                    if not lines:
                        continue
                    status_line = lines[0].strip()
                    block_headers: Dict[str, str] = {}
                    for line in lines[1:]:
                        if ":" in line:
                            k, v = line.split(":", 1)
                            block_headers[k.strip().lower()] = v.strip()
                    headers_by_url.append({
                        "status_line": status_line,
                        "headers": block_headers
                    })
                    if "location" in block_headers:
                        redirect_chain.append(f"{status_line} -> {block_headers['location']}")
                    else:
                        redirect_chain.append(f"{status_line} (Final)")
            else:
                raw_output_parts.append(f"[curl error: {stderr.strip()}]")
                limitations.append(f"curl command failed or target unreachable: {stderr.strip()[:100]}")
        else:
            limitations.append(
                f"Binary 'curl' not installed. Falling back to internal HTTP client.\n"
                f"{self.get_install_instructions(missing)}"
            )

        # Fallback if curl was unavailable or empty
        if not headers_by_url:
            for proto in ["https", "http"]:
                url = f"{proto}://{domain}"
                commands_run.append(f"HTTP GET: {url}")
                code, resp_headers, _, final_url = self.safe_http_get(url, timeout=10)
                if code > 0:
                    headers_by_url.append({
                        "status_line": f"HTTP/1.1 {code}",
                        "headers": {k.lower(): v for k, v in resp_headers.items()}
                    })
                    redirect_chain.append(f"{url} -> {final_url} (HTTP {code})")
                    raw_output_parts.append(f"=== [ Response from {url} ] ===")
                    for k, v in resp_headers.items():
                        raw_output_parts.append(f"{k}: {v}")
                    break

        # Analyze final response headers
        final_headers: Dict[str, str] = {}
        if headers_by_url:
            final_headers = headers_by_url[-1]["headers"]

        server_banner = final_headers.get("server")
        powered_by = final_headers.get("x-powered-by")

        # CDN Detection
        if "cf-ray" in final_headers or "cf-cache-status" in final_headers:
            detected_cdn = "Cloudflare Edge Reverse Proxy"
        elif "x-amz-cf-id" in final_headers:
            detected_cdn = "Amazon CloudFront CDN"
        elif "x-sucuri-id" in final_headers:
            detected_cdn = "Sucuri CloudProxy WAF"
        elif "x-served-by" in final_headers and "fastly" in final_headers.get("x-served-by", "").lower():
            detected_cdn = "Fastly CDN"

        # Security Headers Audit
        sec_audit: Dict[str, Dict[str, Any]] = {}
        missing_sec_headers: List[str] = []
        present_sec_headers: List[str] = []

        for h_name, meta in SECURITY_HEADERS_DEF.items():
            h_key = h_name.lower()
            if h_key in final_headers:
                present_sec_headers.append(h_name)
                sec_audit[h_name] = {
                    "status": "Present",
                    "value": final_headers[h_key],
                    "details": meta["purpose"]
                }
            else:
                missing_sec_headers.append(h_name)
                sec_audit[h_name] = {
                    "status": "Missing",
                    "value": None,
                    "details": meta["risk_if_missing"]
                }

        # Cookie Analysis
        cookies_analyzed: List[Dict[str, Any]] = []
        set_cookie = final_headers.get("set-cookie")
        if set_cookie:
            c_secure = "secure" in set_cookie.lower()
            c_httponly = "httponly" in set_cookie.lower()
            c_samesite = "samesite" in set_cookie.lower()
            cookies_analyzed.append({
                "cookie_header": set_cookie[:80] + "..." if len(set_cookie) > 80 else set_cookie,
                "secure": c_secure,
                "httponly": c_httponly,
                "samesite": c_samesite
            })

        verified_obs: List[Tuple[str, str]] = []
        inferred_intel: List[str] = []

        if redirect_chain:
            verified_obs.append(("Redirect Chain", " => ".join(redirect_chain)))
        if server_banner:
            verified_obs.append(("Server Banner", server_banner))
        if powered_by:
            verified_obs.append(("X-Powered-By", powered_by))
        verified_obs.append(("Defensive Security Headers Present", f"{len(present_sec_headers)} of {len(SECURITY_HEADERS_DEF)} ({', '.join(present_sec_headers) or 'None'})"))
        verified_obs.append(("Missing Security Headers", ", ".join(missing_sec_headers) or "None"))

        if detected_cdn:
            inferred_intel.append(f"Reverse Proxy / CDN: Protected by {detected_cdn}.")
        if server_banner:
            inferred_intel.append(f"Web Server Technology: {server_banner} (verified via HTTP Server banner).")
        if missing_sec_headers:
            inferred_intel.append(
                f"Defensive Posture Gap: Missing {len(missing_sec_headers)} standard security headers "
                f"({', '.join(missing_sec_headers[:3])})."
            )

        interpretation_lines = [
            f"HTTP Headers & Redirect Analysis for '{domain}':",
            f"1. Redirect Behavior: Handled through {len(redirect_chain)} step(s).",
            f"2. Server Disclosure: Server header reported as '{server_banner or 'Hidden / Suppressed'}'.",
            f"3. Security Header Health: {len(present_sec_headers)}/{len(SECURITY_HEADERS_DEF)} configured.",
            f"   - Present: {', '.join(present_sec_headers) if present_sec_headers else 'None'}",
            f"   - Deficiencies: {', '.join(missing_sec_headers) if missing_sec_headers else 'None (Fully Hardened)'}"
        ]
        interpretation = "\n".join(interpretation_lines)

        full_raw_text = "\n".join(raw_output_parts)
        evidence_file = session.save_artifact(
            filename="http_headers_raw.txt",
            content=full_raw_text,
            activity=self.name,
            command="; ".join(commands_run),
            notes=f"HTTP response headers and redirect chain for {domain}"
        )

        status = "success" if headers_by_url else "partial"
        summary = (
            f"Redirects: {len(redirect_chain)} | Server: {server_banner or 'Hidden'} | "
            f"Security Headers: {len(present_sec_headers)}/{len(SECURITY_HEADERS_DEF)} present"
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
                "redirect_chain": redirect_chain,
                "server_banner": server_banner,
                "powered_by": powered_by,
                "detected_cdn": detected_cdn,
                "security_headers_present": present_sec_headers,
                "security_headers_missing": missing_sec_headers,
                "cookies_analyzed": cookies_analyzed
            },
            verified_observations=verified_obs,
            inferred_intelligence=inferred_intel,
            interpretation=interpretation,
            limitations_errors=limitations,
            evidence_filename=evidence_file.name,
            confidence="Verified Observation (HTTP Wire Data)"
        )
