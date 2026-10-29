"""
Module 6: Public Certificate Transparency (CT) Logs Analysis for ICE Institute Footprinting Lab.
Queries public Certificate Transparency logs (crt.sh) via REST API to discover historical
certificate issuances, associated CAs, and passive subdomains without touching target servers.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Set, Tuple

from ice_recon.evidence import RunSession
from ice_recon.modules.base import BaseReconModule, ReconResult
from ice_recon.scope import TargetScope


class CrtShModule(BaseReconModule):
    key = "crt_sh"
    name = "Public Certificate-Transparency Information"
    description = "Queries public CT logs (crt.sh) to uncover certificate history and passive subdomains."
    required_binaries = []

    def execute(self, domain: str, scope: TargetScope, session: RunSession) -> ReconResult:
        commands_run: List[str] = []
        raw_output = ""
        limitations: List[str] = []
        verified_obs: List[Tuple[str, str]] = []
        inferred_intel: List[str] = []

        subdomains_discovered: Set[str] = set()
        issuers_seen: Set[str] = set()
        total_cert_records = 0
        latest_entry_date: Optional[str] = None

        # crt.sh query URL
        query_url = f"https://crt.sh/?q=%25.{domain}&output=json"
        commands_run.append(f"HTTP GET: {query_url}")

        code, headers, body, _ = self.safe_http_get(query_url, timeout=12)

        if code == 200 and body.strip():
            raw_output = body[:500000]  # Cap at 500KB
            try:
                records = json.loads(body)
                if isinstance(records, list):
                    total_cert_records = len(records)
                    for rec in records:
                        # Extract name_value and common_name
                        name_val = rec.get("name_value", "")
                        issuer_name = rec.get("issuer_name", "")
                        entry_date = rec.get("entry_timestamp", "") or rec.get("not_before", "")
                        
                        if entry_date and (not latest_entry_date or entry_date > latest_entry_date):
                            latest_entry_date = entry_date

                        if issuer_name:
                            # Extract O= if present
                            if "O=" in issuer_name:
                                org = issuer_name.split("O=")[1].split(",")[0].strip('"')
                                issuers_seen.add(org)
                            else:
                                issuers_seen.add(issuer_name[:40])

                        # name_value can contain multiple hostnames separated by newlines
                        for host in name_val.splitlines():
                            host_clean = host.strip().lower()
                            # Strip wildcards (*.domain.com -> domain.com)
                            if host_clean.startswith("*."):
                                host_clean = host_clean[2:]
                            if host_clean and host_clean.endswith(domain.lower()):
                                subdomains_discovered.add(host_clean)
            except Exception as e:
                limitations.append(f"crt.sh JSON parsing exception: {e}")
        elif code == 504 or code == 502:
            raw_output = f"crt.sh upstream gateway timeout (HTTP {code})"
            limitations.append("crt.sh public service experienced temporary timeout / high load.")
        elif code > 0:
            raw_output = f"crt.sh returned HTTP {code}: {body[:500]}"
            limitations.append(f"crt.sh returned HTTP status code {code}")
        else:
            raw_output = f"Connection failed to crt.sh: {body}"
            limitations.append("Failed to establish network connection to crt.sh.")

        # Filter sorted subdomains
        sorted_subdomains = sorted(list(subdomains_discovered))

        # Assemble verified observations
        verified_obs.append(("Total CT Log Entries Found", str(total_cert_records)))
        verified_obs.append(("Unique Subdomains Discovered", str(len(sorted_subdomains))))
        if sorted_subdomains:
            sample_count = min(8, len(sorted_subdomains))
            verified_obs.append((f"Subdomain Sample ({sample_count})", ", ".join(sorted_subdomains[:sample_count])))
        if issuers_seen:
            verified_obs.append(("Historical Certificate Authorities", ", ".join(sorted(list(issuers_seen))[:5])))
        if latest_entry_date:
            verified_obs.append(("Latest CT Log Timestamp", latest_entry_date))

        # Inferred intelligence
        inferred_intel.append(
            f"Passive Reconnaissance Value: Discovered {len(sorted_subdomains)} hostnames entirely out-of-band "
            f"without sending any network probe to the target system."
        )
        if len(sorted_subdomains) > 0:
            inferred_intel.append(
                "Historical vs Live: CT entries prove that a certificate was previously issued, but does NOT "
                "guarantee the host is actively online today (verified observation: issuance logged; inferred: potential host)."
            )

        interpretation_lines = [
            f"Public Certificate Transparency (CT) Analysis for '{domain}':",
            f"1. CT Log Volume: Located {total_cert_records} historical certificate records.",
            f"2. Subdomain Disclosures: {len(sorted_subdomains)} unique hostname(s) identified passively.",
            f"3. Issuers: Handled historically by {', '.join(sorted(list(issuers_seen))[:3]) if issuers_seen else 'None identified'}.",
            f"4. Analytical Note: RFC 6962 requires modern public CAs to publish certificates to CT logs, making this a premier OSINT resource."
        ]
        interpretation = "\n".join(interpretation_lines)

        evidence_file = session.save_artifact(
            filename="crt_sh_raw.json",
            content=raw_output or "{}",
            activity=self.name,
            command="; ".join(commands_run),
            notes=f"Public CT log query results for {domain}"
        )

        status = "success" if total_cert_records > 0 else ("partial" if code == 200 else "failed")
        summary = (
            f"CT Logs: {total_cert_records} records | "
            f"Passive Subdomains: {len(sorted_subdomains)} discovered | "
            f"Issuers: {len(issuers_seen)}"
        )

        return ReconResult(
            module_key=self.key,
            module_name=self.name,
            target_domain=domain,
            status=status,
            commands_run=commands_run,
            raw_output=raw_output,
            summary=summary,
            key_data={
                "total_records": total_cert_records,
                "discovered_subdomains": sorted_subdomains,
                "issuers": sorted(list(issuers_seen)),
                "latest_entry_date": latest_entry_date
            },
            verified_observations=verified_obs,
            inferred_intelligence=inferred_intel,
            interpretation=interpretation,
            limitations_errors=limitations,
            evidence_filename=evidence_file.name,
            confidence="Verified Observation (Public CT Append-Only Log)"
        )
