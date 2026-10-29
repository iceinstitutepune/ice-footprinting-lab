"""
Module 2: WHOIS & RDAP Information Gathering for ICE Institute Footprinting Lab.
Queries domain registration metadata, registrar details, lifecycle dates, and
nameservers via WHOIS utility and fallback RDAP (RFC 7482) REST queries.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from ice_recon.evidence import RunSession
from ice_recon.modules.base import BaseReconModule, ReconResult
from ice_recon.scope import TargetScope

# RDAP bootstrap endpoints by TLD
RDAP_BOOTSTRAP = {
    "com": "https://rdap.verisign.com/com/v1/domain/",
    "net": "https://rdap.verisign.com/net/v1/domain/",
    "org": "https://rdap.publicinterestregistry.org/rdap/domain/",
    "in": "https://registry.in/rdap/domain/"
}


class WhoisRdapModule(BaseReconModule):
    key = "whois_rdap"
    name = "WHOIS / RDAP Information"
    description = "Retrieves domain registrar, registration dates, and ownership metadata."
    required_binaries = ["whois"]

    def execute(self, domain: str, scope: TargetScope, session: RunSession) -> ReconResult:
        commands_run: List[str] = []
        raw_output_parts: List[str] = []
        limitations: List[str] = []
        verified_obs: List[Tuple[str, str]] = []
        inferred_intel: List[str] = []

        registrar: Optional[str] = None
        created_date: Optional[str] = None
        expiry_date: Optional[str] = None
        updated_date: Optional[str] = None
        domain_status: List[str] = []
        nameservers: List[str] = []
        privacy_detected: bool = False

        has_whois, missing = self.check_dependencies()

        if has_whois:
            cmd = ["whois", domain]
            cmd_str = f"whois {domain}"
            commands_run.append(cmd_str)
            ret, stdout, stderr = self.run_command_safe(cmd, timeout=12)
            
            raw_output_parts.append(f"=== [ WHOIS Output for {domain} ] ===")
            raw_output_parts.append(f"Command: {cmd_str}\n")
            if ret == 0 and stdout.strip():
                raw_output_parts.append(stdout)
                
                # Parse standard WHOIS fields
                for line in stdout.splitlines():
                    line_clean = line.strip()
                    lower_line = line_clean.lower()
                    
                    if not registrar and ("registrar:" in lower_line or "sponsoring registrar:" in lower_line):
                        registrar = line_clean.split(":", 1)[1].strip()
                    elif not created_date and ("creation date:" in lower_line or "created:" in lower_line or "registration date:" in lower_line):
                        created_date = line_clean.split(":", 1)[1].strip()
                    elif not expiry_date and ("registry expiry date:" in lower_line or "expiry date:" in lower_line or "expiration date:" in lower_line or "paid-till:" in lower_line):
                        expiry_date = line_clean.split(":", 1)[1].strip()
                    elif not updated_date and ("updated date:" in lower_line or "last updated:" in lower_line):
                        updated_date = line_clean.split(":", 1)[1].strip()
                    elif "domain status:" in lower_line or "status:" in lower_line:
                        status_val = line_clean.split(":", 1)[1].strip().split()[0]
                        if status_val and status_val not in domain_status:
                            domain_status.append(status_val)
                    elif "name server:" in lower_line or "nserver:" in lower_line:
                        ns_val = line_clean.split(":", 1)[1].strip().lower()
                        if ns_val and ns_val not in nameservers:
                            nameservers.append(ns_val)
                    
                    # Privacy proxy detection
                    if any(priv in lower_line for priv in ["privacy", "redacted", "whoisguard", "withheld", "proxy", "contact privacy"]):
                        privacy_detected = True
            else:
                raw_output_parts.append(f"[WHOIS error: {stderr.strip() or 'No response'}]")
                limitations.append(f"WHOIS client failed or timed out: {stderr.strip()[:100]}")
        else:
            limitations.append(
                f"Binary 'whois' not installed. Attempting RDAP web fallback.\n"
                f"{self.get_install_instructions(missing)}"
            )

        # Fallback to RDAP if WHOIS produced insufficient data
        if not registrar or not created_date:
            tld = domain.split(".")[-1].lower()
            rdap_base = RDAP_BOOTSTRAP.get(tld, f"https://rdap.org/domain/")
            rdap_url = f"{rdap_base}{domain}"
            commands_run.append(f"RDAP Query: {rdap_url}")
            code, headers, body, _ = self.safe_http_get(rdap_url, timeout=10)

            if code == 200 and body:
                raw_output_parts.append(f"\n=== [ RDAP JSON Output for {domain} ] ===")
                raw_output_parts.append(body[:50000])  # limit raw RDAP size
                try:
                    rdap_data = json.loads(body)
                    # Extract entities
                    for entity in rdap_data.get("entities", []):
                        roles = entity.get("roles", [])
                        if "registrar" in roles and not registrar:
                            vcard = entity.get("vcardArray", [])
                            if len(vcard) > 1:
                                for prop in vcard[1]:
                                    if prop[0] == "fn":
                                        registrar = prop[3]
                    # Extract events (creation, expiration)
                    for event in rdap_data.get("events", []):
                        action = event.get("eventAction", "")
                        date = event.get("eventDate", "")
                        if action == "registration" and not created_date:
                            created_date = date
                        elif action == "expiration" and not expiry_date:
                            expiry_date = date
                        elif action == "last changed" and not updated_date:
                            updated_date = date
                    # Extract nameservers
                    for ns in rdap_data.get("nameservers", []):
                        ns_name = ns.get("ldhName", "").lower()
                        if ns_name and ns_name not in nameservers:
                            nameservers.append(ns_name)
                    # Status
                    if not domain_status:
                        domain_status = rdap_data.get("status", [])
                except Exception as e:
                    limitations.append(f"RDAP parsing error: {e}")
            elif code != 200:
                limitations.append(f"RDAP query returned HTTP {code}")

        # Assemble verified observations
        if registrar:
            verified_obs.append(("Registrar", registrar))
        if created_date:
            verified_obs.append(("Creation Date", created_date))
        if expiry_date:
            verified_obs.append(("Expiration Date", expiry_date))
        if updated_date:
            verified_obs.append(("Last Updated", updated_date))
        if domain_status:
            verified_obs.append(("Domain Status", ", ".join(domain_status[:3])))
        if nameservers:
            verified_obs.append(("Registered Nameservers", ", ".join(nameservers[:4])))
        verified_obs.append(("WHOIS Privacy / GDPR Redaction", "Detected (Protected)" if privacy_detected else "Not Detected / Public"))

        # Infer intelligence
        if privacy_detected:
            inferred_intel.append(
                "Ownership Privacy Shield: Registrant details are masked by WHOIS privacy proxy or GDPR redaction."
            )
        else:
            inferred_intel.append(
                "No WHOIS privacy proxy detected: Direct registrant entity details may be visible in unredacted registries."
            )

        if registrar:
            inferred_intel.append(f"Domain Management: Registered through {registrar}.")

        if created_date:
            inferred_intel.append(f"Domain Longevity: Initial registration timestamp is {created_date}.")

        interpretation_lines = [
            f"WHOIS & RDAP footprinting for '{domain}':",
            f"1. Registrar: {registrar or 'Unknown / Not resolved'}.",
            f"2. Lifecycle: Created on '{created_date or 'N/A'}' and set to expire on '{expiry_date or 'N/A'}'.",
            f"3. Privacy Status: {'Contact details masked by privacy service' if privacy_detected else 'Standard registry entry'}.",
            f"4. Security Status: {', '.join(domain_status) if domain_status else 'Normal active state'}."
        ]
        interpretation = "\n".join(interpretation_lines)

        full_raw_text = "\n".join(raw_output_parts)
        evidence_file = session.save_artifact(
            filename="whois_rdap_raw.txt",
            content=full_raw_text,
            activity=self.name,
            command="; ".join(commands_run),
            notes="WHOIS / RDAP registry response metadata"
        )

        status = "success" if (registrar or created_date) else "partial"
        summary = (
            f"Registrar: {registrar or 'N/A'} | "
            f"Created: {created_date or 'N/A'} | "
            f"Expires: {expiry_date or 'N/A'} | "
            f"Privacy: {'Yes' if privacy_detected else 'No'}"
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
                "registrar": registrar,
                "creation_date": created_date,
                "expiration_date": expiry_date,
                "updated_date": updated_date,
                "domain_status": domain_status,
                "nameservers": nameservers,
                "privacy_detected": privacy_detected
            },
            verified_observations=verified_obs,
            inferred_intelligence=inferred_intel,
            interpretation=interpretation,
            limitations_errors=limitations,
            evidence_filename=evidence_file.name,
            confidence="Verified Observation (Registry records)"
        )
