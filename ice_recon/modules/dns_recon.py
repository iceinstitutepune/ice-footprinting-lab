"""
Module 1: DNS Reconnaissance for ICE Institute Footprinting Lab.
Queries authoritative and public DNS records (A, AAAA, MX, NS, TXT, SOA, CAA)
using dig or DNS utilities, parses record types, and deduces infrastructure providers.
"""

from __future__ import annotations

import re
import socket
from typing import Any, Dict, List, Tuple

from ice_recon.evidence import RunSession
from ice_recon.modules.base import BaseReconModule, ReconResult
from ice_recon.scope import TargetScope

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA"]

DNS_PROVIDER_SIGNATURES = {
    "Cloudflare": ["cloudflare.com", "ns.cloudflare.com"],
    "Amazon Route 53": ["awsdns", "route53.com"],
    "Google Cloud DNS": ["googledomains.com", "google.com", "dns.google"],
    "GoDaddy": ["domaincontrol.com", "godaddy.com"],
    "Hostinger": ["hostinger.com", "dns-parking.com"],
    "Namecheap": ["registrar-servers.com", "namecheap.com"],
    "DigitalOcean": ["digitalocean.com"],
    "Bluehost": ["bluehost.com"],
    "HostGator": ["hostgator.com"],
    "OVHcloud": ["ovh.net"]
}

MAIL_PROVIDER_SIGNATURES = {
    "Google Workspace / Gmail": ["google.com", "googlemail.com", "l.google.com"],
    "Microsoft 365 / Outlook": ["outlook.com", "protection.outlook.com"],
    "Zoho Mail": ["zoho.com", "zoho.in"],
    "Proton Mail": ["protonmail.ch", "proton.me"],
    "Yandex Mail": ["yandex.net"],
    "Fastmail": ["messagingengine.com"],
    "Mimecast": ["mimecast.com"]
}


class DnsReconModule(BaseReconModule):
    key = "dns_recon"
    name = "DNS Reconnaissance"
    description = "Queries and analyzes DNS records (A, AAAA, MX, NS, TXT, SOA, CAA)."
    required_binaries = ["dig"]

    def execute(self, domain: str, scope: TargetScope, session: RunSession) -> ReconResult:
        commands_run: List[str] = []
        raw_sections: List[str] = []
        parsed_records: Dict[str, List[str]] = {t: [] for t in RECORD_TYPES}
        limitations: List[str] = []
        has_dig, missing = self.check_dependencies()

        if has_dig:
            for rtype in RECORD_TYPES:
                cmd_args = ["dig", "+noall", "+answer", domain, rtype]
                cmd_str = f"dig +noall +answer {domain} {rtype}"
                commands_run.append(cmd_str)
                ret, stdout, stderr = self.run_command_safe(cmd_args, timeout=8)
                
                raw_sections.append(f"=== [ {rtype} RECORDS for {domain} ] ===")
                raw_sections.append(f"Command: {cmd_str}")
                if ret == 0 and stdout.strip():
                    raw_sections.append(stdout.strip())
                    for line in stdout.strip().splitlines():
                        parts = line.split()
                        if len(parts) >= 5:
                            # Standard dig format: <name> <ttl> <class> <type> <data...>
                            record_data = " ".join(parts[4:])
                            parsed_records[rtype].append(record_data)
                elif ret != 0:
                    raw_sections.append(f"[Error: {stderr.strip() or 'Non-zero exit'}]")
                    limitations.append(f"Query for {rtype} records encountered error: {stderr.strip()[:100]}")
                else:
                    raw_sections.append("(No records returned)")
                raw_sections.append("")
        else:
            limitations.append(
                f"Binary 'dig' not installed. Falling back to basic socket resolution for A records.\n"
                f"{self.get_install_instructions(missing)}"
            )
            try:
                ip_list = socket.gethostbyname_ex(domain)[2]
                parsed_records["A"] = ip_list
                raw_sections.append(f"=== [ Fallback Socket A Records for {domain} ] ===")
                for ip in ip_list:
                    raw_sections.append(f"{domain}. IN A {ip}")
            except Exception as e:
                limitations.append(f"Fallback socket resolution failed: {e}")

        # Distinguish verified observations vs inferred intelligence
        verified_obs: List[Tuple[str, str]] = []
        inferred_intel: List[str] = []
        spf_record: Optional[str] = None
        dmarc_record: Optional[str] = None

        for rtype, records in parsed_records.items():
            if records:
                verified_obs.append((f"{rtype} Records ({len(records)})", ", ".join(records[:4]) + ("..." if len(records) > 4 else "")))

        # Analyze Nameservers -> Infer DNS Provider
        all_ns = " ".join(parsed_records["NS"]).lower()
        detected_dns_provider = "Custom / Unidentified Nameservers"
        for provider, sigs in DNS_PROVIDER_SIGNATURES.items():
            if any(sig in all_ns for sig in sigs):
                detected_dns_provider = provider
                break
        if parsed_records["NS"]:
            inferred_intel.append(f"Authoritative DNS Hosting Provider: {detected_dns_provider} (based on NS patterns)")

        # Analyze MX Records -> Infer Mail Provider
        all_mx = " ".join(parsed_records["MX"]).lower()
        detected_mail_provider = "Custom / Self-Hosted / Shared cPanel Mail"
        for provider, sigs in MAIL_PROVIDER_SIGNATURES.items():
            if any(sig in all_mx for sig in sigs):
                detected_mail_provider = provider
                break
        if parsed_records["MX"]:
            inferred_intel.append(f"Primary Email Infrastructure: {detected_mail_provider} (based on MX records)")
        else:
            inferred_intel.append("No MX records identified: Root domain may not receive incoming mail directly.")

        # Analyze TXT records for SPF and Domain Verification tokens
        for txt in parsed_records["TXT"]:
            txt_clean = txt.strip('"')
            if "v=spf1" in txt_clean:
                spf_record = txt_clean
                verified_obs.append(("Sender Policy Framework (SPF)", spf_record))
                if "-all" in spf_record:
                    inferred_intel.append("SPF Policy: Hard Fail (-all) - Strong protection against unauthorized email spoofing.")
                elif "~all" in spf_record:
                    inferred_intel.append("SPF Policy: Soft Fail (~all) - Messages from unlisted IPs flagged/marked as spam.")
                elif "+all" in spf_record:
                    inferred_intel.append("SPF Policy: Open Allow (+all) - CRITICAL: Any server permitted to send on domain's behalf!")
            if "google-site-verification=" in txt_clean:
                inferred_intel.append("Domain verified with Google Services / Search Console.")
            if "MS=" in txt_clean or "verify" in txt_clean.lower():
                inferred_intel.append(f"Third-party ownership verification token present: {txt_clean[:35]}...")

        # Analyze CAA records
        if parsed_records["CAA"]:
            verified_obs.append(("CAA Records", "; ".join(parsed_records["CAA"])))
            inferred_intel.append(f"Certificate Authority Authorization configured: {len(parsed_records['CAA'])} rule(s) restrict TLS issuance.")
        else:
            inferred_intel.append("No CAA records configured: Any publicly trusted CA can issue certificates for this domain.")

        # Interpret results in beginner-friendly language
        interpretation_lines = [
            f"DNS reconnaissance queried {len(RECORD_TYPES)} standard resource record types for '{domain}'.",
            f"1. IP Resolution: Found {len(parsed_records['A'])} IPv4 (A) record(s) and {len(parsed_records['AAAA'])} IPv6 (AAAA) record(s).",
            f"2. Nameservers: {len(parsed_records['NS'])} NS records indicate authoritative resolution handled by {detected_dns_provider}.",
            f"3. Mail Routing: MX records indicate routing towards {detected_mail_provider}.",
            f"4. Email Security (SPF): {'Configured (' + spf_record + ')' if spf_record else 'Missing - No SPF TXT record discovered!'}.",
            f"5. Certificate Restrictions (CAA): {'Configured' if parsed_records['CAA'] else 'Not configured (standard default)'}."
        ]
        interpretation = "\n".join(interpretation_lines)

        full_raw_text = "\n".join(raw_sections)
        evidence_file = session.save_artifact(
            filename="dns_recon_raw.txt",
            content=full_raw_text,
            activity=self.name,
            command="; ".join(commands_run),
            notes=f"DNS query results across {len(RECORD_TYPES)} record types"
        )

        status = "success" if any(parsed_records.values()) else "partial"
        summary = (
            f"Found {len(parsed_records['A'])} A, {len(parsed_records['MX'])} MX, "
            f"{len(parsed_records['NS'])} NS, {len(parsed_records['TXT'])} TXT records. "
            f"DNS Host: {detected_dns_provider}."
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
                "A_records": parsed_records["A"],
                "AAAA_records": parsed_records["AAAA"],
                "MX_records": parsed_records["MX"],
                "NS_records": parsed_records["NS"],
                "TXT_records": parsed_records["TXT"],
                "SOA_records": parsed_records["SOA"],
                "CAA_records": parsed_records["CAA"],
                "detected_dns_provider": detected_dns_provider,
                "detected_mail_provider": detected_mail_provider,
                "spf_configured": bool(spf_record)
            },
            verified_observations=verified_obs,
            inferred_intelligence=inferred_intel,
            interpretation=interpretation,
            limitations_errors=limitations,
            evidence_filename=evidence_file.name,
            confidence="Verified Observation (DNS wire data)"
        )
