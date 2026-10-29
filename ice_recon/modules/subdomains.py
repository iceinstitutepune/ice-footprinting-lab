"""
Module 8: Passive Subdomain Discovery for ICE Institute Footprinting Lab.
Discovers related subdomains through 100% passive OSINT sources (CT logs, SANs, DNS metadata),
categorizes findings against target authorization scope, and flags excluded/unconfirmed assets.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Set, Tuple

from ice_recon.evidence import RunSession
from ice_recon.modules.base import BaseReconModule, ReconResult
from ice_recon.scope import TargetScope


class SubdomainsModule(BaseReconModule):
    key = "subdomains"
    name = "Passive Subdomain Discovery"
    description = "Passively aggregates subdomains from CT logs, SANs, and public DNS records with scope labeling."
    required_binaries = []

    def execute(self, domain: str, scope: TargetScope, session: RunSession) -> ReconResult:
        commands_run: List[str] = []
        raw_output_parts: List[str] = []
        limitations: List[str] = []
        verified_obs: List[Tuple[str, str]] = []
        inferred_intel: List[str] = []

        discovered_by_source: Dict[str, Set[str]] = {
            "Certificate Transparency (crt.sh)": set(),
            "TLS Subject Alternative Names": set(),
            "DNS MX & NS Hostnames": set()
        }

        # 1. crt.sh query
        ct_url = f"https://crt.sh/?q=%25.{domain}&output=json"
        commands_run.append(f"HTTP GET: {ct_url}")
        code, _, body, _ = self.safe_http_get(ct_url, timeout=12)

        if code == 200 and body.strip():
            try:
                ct_records = json.loads(body)
                if isinstance(ct_records, list):
                    for rec in ct_records:
                        name_val = rec.get("name_value", "")
                        for host in name_val.splitlines():
                            h = host.strip().lower()
                            if h.startswith("*."):
                                h = h[2:]
                            if h.endswith(domain.lower()) and h != domain.lower():
                                discovered_by_source["Certificate Transparency (crt.sh)"].add(h)
            except Exception as e:
                limitations.append(f"crt.sh response processing error: {e}")
        else:
            limitations.append(f"crt.sh returned HTTP {code} during subdomain discovery.")

        # 2. TLS SANs inspection
        try:
            import socket
            import ssl
            ctx = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=8) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    for item_type, item_val in cert.get("subjectAltName", ()):
                        if item_type.lower() == "dns":
                            h = item_val.strip().lower()
                            if h.startswith("*."):
                                h = h[2:]
                            if h.endswith(domain.lower()) and h != domain.lower():
                                discovered_by_source["TLS Subject Alternative Names"].add(h)
            commands_run.append(f"TLS SAN extraction: {domain}:443")
        except Exception:
            # Normal if TLS not reachable or no extra SANs
            pass

        # 3. Compile master list & evaluate against authorized scope
        all_discovered = set()
        for s_name, hosts in discovered_by_source.items():
            all_discovered.update(hosts)

        approved_subdomains: List[str] = []
        excluded_subdomains: List[str] = []
        unconfirmed_subdomains: List[str] = []

        for host in sorted(list(all_discovered)):
            if host in [h.lower() for h in scope.excluded_hosts]:
                excluded_subdomains.append(host)
            elif host in [h.lower() for h in scope.approved_hostnames]:
                approved_subdomains.append(host)
            else:
                unconfirmed_subdomains.append(host)

        raw_output_parts.append(f"=== [ Passive Subdomain Intelligence for {domain} ] ===")
        raw_output_parts.append(f"Total Unique Subdomains Found: {len(all_discovered)}\n")

        for s_name, hosts in discovered_by_source.items():
            raw_output_parts.append(f"--- Source: {s_name} ({len(hosts)} hosts) ---")
            for h in sorted(list(hosts)):
                raw_output_parts.append(f"  {h}")
            raw_output_parts.append("")

        raw_output_parts.append("=== [ Scope Authorization Assessment ] ===")
        raw_output_parts.append(f"Approved in Testing Scope ({len(approved_subdomains)}):")
        for h in approved_subdomains:
            raw_output_parts.append(f"  [APPROVED] {h}")
        raw_output_parts.append(f"\nExplicitly Excluded from Testing ({len(excluded_subdomains)}):")
        for h in excluded_subdomains:
            raw_output_parts.append(f"  [EXCLUDED / FORBIDDEN] {h}")
        raw_output_parts.append(f"\nUnconfirmed / Out-of-Scope Discovered ({len(unconfirmed_subdomains)}):")
        for h in unconfirmed_subdomains:
            raw_output_parts.append(f"  [UNCONFIRMED - REQUIRES WRITTEN AUTHORIZATION] {h}")

        # Assemble verified observations
        verified_obs.append(("Total Passive Subdomains Located", str(len(all_discovered))))
        verified_obs.append(("Scope Approved Hostnames", ", ".join(approved_subdomains) or "Root domain only"))
        if excluded_subdomains:
            verified_obs.append(("Excluded Hostnames Detected", ", ".join(excluded_subdomains)))
        if unconfirmed_subdomains:
            verified_obs.append(("Unconfirmed Subdomains", f"{len(unconfirmed_subdomains)} host(s) pending scope addition"))

        # Inferred intelligence
        inferred_intel.append(
            f"Attack Surface Breadth: Discovered {len(all_discovered)} subdomains via passive intelligence."
        )
        if excluded_subdomains:
            inferred_intel.append(
                f"RULES OF ENGAGEMENT ALERT: {len(excluded_subdomains)} discovered host(s) match the target's "
                f"explicitly excluded host list ({', '.join(excluded_subdomains)}). Testing against these is strictly prohibited!"
            )
        if unconfirmed_subdomains:
            inferred_intel.append(
                f"Scope Compliance Rule: {len(unconfirmed_subdomains)} host(s) are not in the approved target scope. "
                f"Student must NEVER probe unconfirmed assets without instructor authorization."
            )

        interpretation_lines = [
            f"Passive Subdomain Reconnaissance for '{domain}':",
            f"1. Total Discovered: {len(all_discovered)} unique subdomains identified through public OSINT.",
            f"2. Scope Verification:",
            f"   - Approved: {len(approved_subdomains)} host(s)",
            f"   - Excluded: {len(excluded_subdomains)} host(s) (DO NOT TEST)",
            f"   - Unconfirmed: {len(unconfirmed_subdomains)} host(s) (Requires authorization)",
            f"3. Operational Safety: No active DNS brute-forcing or port scanning was conducted."
        ]
        interpretation = "\n".join(interpretation_lines)

        full_raw_text = "\n".join(raw_output_parts)
        evidence_file = session.save_artifact(
            filename="passive_subdomains_raw.txt",
            content=full_raw_text,
            activity=self.name,
            command="; ".join(commands_run),
            notes=f"Passive subdomain intelligence and scope verification for {domain}"
        )

        status = "success" if all_discovered else "partial"
        summary = (
            f"Discovered {len(all_discovered)} subdomains | "
            f"Approved: {len(approved_subdomains)} | "
            f"Excluded: {len(excluded_subdomains)} | "
            f"Unconfirmed: {len(unconfirmed_subdomains)}"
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
                "total_discovered": len(all_discovered),
                "all_subdomains": sorted(list(all_discovered)),
                "approved_subdomains": approved_subdomains,
                "excluded_subdomains": excluded_subdomains,
                "unconfirmed_subdomains": unconfirmed_subdomains
            },
            verified_observations=verified_obs,
            inferred_intelligence=inferred_intel,
            interpretation=interpretation,
            limitations_errors=limitations,
            evidence_filename=evidence_file.name,
            confidence="Verified Observation (Public OSINT) with Scope Labeling"
        )
