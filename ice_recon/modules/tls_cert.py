"""
Module 5: TLS Certificate Analysis for ICE Institute Footprinting Lab.
Extracts X.509 certificate metadata, Subject Alternative Names (SANs),
issuing CA, cryptographic algorithms, validity dates, and SHA-256 fingerprints.
"""

from __future__ import annotations

import datetime
import socket
import ssl
from typing import Any, Dict, List, Optional, Tuple

from ice_recon.evidence import RunSession
from ice_recon.modules.base import BaseReconModule, ReconResult
from ice_recon.scope import TargetScope


class TlsCertModule(BaseReconModule):
    key = "tls_cert"
    name = "TLS Certificate Analysis"
    description = "Inspects SSL/TLS certificates, CA issuers, validity windows, and SANs."
    required_binaries = ["openssl"]

    def execute(self, domain: str, scope: TargetScope, session: RunSession) -> ReconResult:
        commands_run: List[str] = []
        raw_output_parts: List[str] = []
        limitations: List[str] = []
        has_openssl, missing = self.check_dependencies()

        subject_cn: Optional[str] = None
        issuer_org: Optional[str] = None
        issuer_cn: Optional[str] = None
        not_before: Optional[str] = None
        not_after: Optional[str] = None
        days_left: Optional[int] = None
        san_list: List[str] = []
        tls_version: Optional[str] = None
        sha256_fp: Optional[str] = None

        port = 443

        # Method 1: Python ssl module (always safe, cross-platform)
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((domain, port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    tls_version = ssock.version()
                    cipher = ssock.cipher()

                    # Extract Subject
                    subject = dict(x[0] for x in cert.get("subject", ()))
                    subject_cn = subject.get("commonName")
                    
                    # Extract Issuer
                    issuer = dict(x[0] for x in cert.get("issuer", ()))
                    issuer_org = issuer.get("organizationName")
                    issuer_cn = issuer.get("commonName")

                    not_before = cert.get("notBefore")
                    not_after = cert.get("notAfter")
                    
                    # Parse expiration date
                    if not_after:
                        # Format example: 'Apr 15 12:00:00 2026 GMT'
                        try:
                            exp_dt = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
                            now = datetime.datetime.now(datetime.timezone.utc)
                            days_left = (exp_dt - now).days
                        except Exception:
                            pass

                    # Extract SANs
                    sans = cert.get("subjectAltName", ())
                    for san_type, san_val in sans:
                        if san_type.lower() == "dns" and san_val not in san_list:
                            san_list.append(san_val)

                    raw_output_parts.append(f"=== [ Python SSL Socket Inspection for {domain}:{port} ] ===")
                    raw_output_parts.append(f"Negotiated Protocol: {tls_version}")
                    raw_output_parts.append(f"Negotiated Cipher: {cipher}")
                    raw_output_parts.append(f"Subject CN: {subject_cn}")
                    raw_output_parts.append(f"Issuer: {issuer_org} ({issuer_cn})")
                    raw_output_parts.append(f"Validity: {not_before} -> {not_after} ({days_left} days remaining)")
                    raw_output_parts.append(f"SANs: {', '.join(san_list)}\n")
                    commands_run.append(f"ssl.wrap_socket({domain}:{port}, SNI={domain})")
        except Exception as e:
            limitations.append(f"Python SSL socket connection failed: {e}")

        # Method 2: OpenSSL CLI command for full raw certificate details & fingerprint
        if has_openssl:
            cmd = ["openssl", "s_client", "-connect", f"{domain}:{port}", "-servername", domain, "-showcerts"]
            cmd_str = f"openssl s_client -connect {domain}:{port} -servername {domain} -showcerts"
            commands_run.append(cmd_str)
            ret, stdout, stderr = self.run_command_safe(cmd, timeout=10)
            
            raw_output_parts.append(f"=== [ OpenSSL s_client Raw Dump for {domain} ] ===")
            raw_output_parts.append(f"Command: {cmd_str}\n")
            if stdout.strip():
                raw_output_parts.append(stdout[:40000])  # Limit to 40KB
                # Calculate fingerprint if cert present
                if "-----BEGIN CERTIFICATE-----" in stdout:
                    cert_pem_block = stdout.split("-----BEGIN CERTIFICATE-----")[1].split("-----END CERTIFICATE-----")[0]
                    clean_b64 = "".join(cert_pem_block.split())
                    import base64
                    import hashlib
                    try:
                        raw_der = base64.b64decode(clean_b64)
                        sha256_fp = hashlib.sha256(raw_der).hexdigest().upper()
                        sha256_fp = ":".join(sha256_fp[i:i+2] for i in range(0, len(sha256_fp), 2))
                    except Exception:
                        pass
            if ret != 0 and not raw_output_parts:
                limitations.append(f"OpenSSL execution error: {stderr.strip()[:100]}")
        else:
            limitations.append(
                f"Binary 'openssl' not installed. Skipped s_client certificate dump.\n"
                f"{self.get_install_instructions(missing)}"
            )

        # Assemble verified observations
        verified_obs: List[Tuple[str, str]] = []
        inferred_intel: List[str] = []

        if subject_cn:
            verified_obs.append(("Subject Common Name (CN)", subject_cn))
        if issuer_org or issuer_cn:
            verified_obs.append(("Issuing Certificate Authority", f"{issuer_org or 'N/A'} ({issuer_cn or 'N/A'})"))
        if not_after:
            verified_obs.append(("Certificate Expiration", f"{not_after} ({days_left} days remaining)"))
        if sha256_fp:
            verified_obs.append(("SHA-256 Fingerprint", sha256_fp))
        if san_list:
            verified_obs.append(("Subject Alternative Names (SANs)", ", ".join(san_list)))
        if tls_version:
            verified_obs.append(("Negotiated TLS Protocol", tls_version))

        # Inferred intelligence
        if days_left is not None:
            if days_left < 15:
                inferred_intel.append(f"Operational Risk: Certificate expires imminently in {days_left} days! Renewal needed.")
            else:
                inferred_intel.append(f"Certificate Lifecycle: Active certificate with {days_left} days of validity remaining.")

        if issuer_org:
            if "Let's Encrypt" in issuer_org:
                inferred_intel.append("CA Profile: Automated free Let's Encrypt certificate (often 90-day automated renewal via certbot/ACME).")
            elif "Cloudflare" in issuer_org:
                inferred_intel.append("CA Profile: Cloudflare Universal SSL certificate issued for edge reverse proxy termination.")
            elif "Google" in issuer_org:
                inferred_intel.append("CA Profile: Google Trust Services managed TLS certificate.")

        if san_list:
            other_hosts = [h for h in san_list if h.lower() != domain.lower()]
            if other_hosts:
                inferred_intel.append(
                    f"Asset Discovery via SANs: Disclosed related hostnames: {', '.join(other_hosts[:6])}."
                )

        interpretation_lines = [
            f"TLS Certificate Reconnaissance for '{domain}':",
            f"1. Identity: Certificate issued to '{subject_cn or 'N/A'}' by '{issuer_org or issuer_cn or 'N/A'}'.",
            f"2. Expiration: {days_left} day(s) until expiry ({not_after or 'Unknown'}).",
            f"3. Protocol: {tls_version or 'N/A'} negotiated.",
            f"4. SAN Disclosures: {len(san_list)} hostnames bound to this certificate, disclosing potential subdomains."
        ]
        interpretation = "\n".join(interpretation_lines)

        full_raw_text = "\n".join(raw_output_parts)
        evidence_file = session.save_artifact(
            filename="tls_certificate_raw.txt",
            content=full_raw_text,
            activity=self.name,
            command="; ".join(commands_run),
            notes=f"TLS/SSL certificate analysis and SAN extraction for {domain}"
        )

        status = "success" if (subject_cn or issuer_org) else "partial"
        summary = (
            f"Issuer: {issuer_org or issuer_cn or 'N/A'} | "
            f"Valid: {days_left if days_left is not None else 'N/A'} days left | "
            f"SANs: {len(san_list)} hosts"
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
                "subject_cn": subject_cn,
                "issuer_org": issuer_org,
                "issuer_cn": issuer_cn,
                "not_before": not_before,
                "not_after": not_after,
                "days_left": days_left,
                "san_list": san_list,
                "tls_version": tls_version,
                "sha256_fingerprint": sha256_fp
            },
            verified_observations=verified_obs,
            inferred_intelligence=inferred_intel,
            interpretation=interpretation,
            limitations_errors=limitations,
            evidence_filename=evidence_file.name,
            confidence="Verified Observation (Cryptographic X.509 Certificate)"
        )
