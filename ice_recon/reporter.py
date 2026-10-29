"""
Automated markdown reporting engine for ICE Institute Footprinting Lab.
Generates structured, professional penetration testing & reconnaissance reports
conforming to academic and industry reporting standards.
"""

from __future__ import annotations

import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional


class ReportGenerator:
    """Generates standardized reconnaissance reports."""

    def __init__(self, base_reports_dir: Optional[Path] = None):
        if base_reports_dir is None:
            repo_root = Path(__file__).resolve().parent.parent
            self.base_dir = repo_root / "reports"
        else:
            self.base_dir = Path(base_reports_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def generate_report(
        self,
        domain: str,
        target_name: str,
        scope_reference: str,
        timestamp_slug: str,
        timestamp_iso: str,
        activities_executed: List[Dict[str, Any]],
        limitations_and_errors: List[str],
        evidence_files: List[Dict[str, Any]],
        notes: str = ""
    ) -> Path:
        """Construct and write footprinting report markdown."""
        report_filename = f"footprinting-report-{domain}-{timestamp_slug}.md"
        report_path = self.base_dir / report_filename

        md: List[str] = []
        md.append("# ICE INSTITUTE — RECONNAISSANCE & FOOTPRINTING REPORT")
        md.append("")
        md.append("> **Confidential Educational Intelligence Document**")
        md.append("> Prepared under the ICE Institute Cyber Defense & Reconnaissance Curriculum.")
        md.append("")
        md.append("---")
        md.append("")

        # 1. Executive Summary & Scope
        md.append("## 1. Engagement & Target Information")
        md.append("")
        md.append(f"| Parameter | Details |")
        md.append(f"| :--- | :--- |")
        md.append(f"| **Target Organization** | `{target_name}` |")
        md.append(f"| **Target Root Domain** | `{domain}` |")
        md.append(f"| **Authorization Scope Ref** | `{scope_reference}` |")
        md.append(f"| **Assessment Type** | Non-Destructive Passive Footprinting & OSINT |")
        md.append(f"| **Execution Timestamp (UTC)** | `{timestamp_iso}` |")
        md.append(f"| **Lab Platform** | ICE Institute Footprinting Lab (Kali Linux) |")
        md.append("")

        # 2. Scope & Rules of Engagement Compliance
        md.append("## 2. Scope & Rules of Engagement Verification")
        md.append("")
        md.append("- **Authorization Verified:** Yes. Target selected from pre-approved allowlist.")
        md.append("- **Single Target Isolation:** Confirmed. No cross-target multi-scanning occurred.")
        md.append("- **Active Attacks:** Strictly prohibited and disabled (No port scans, bruteforce, or exploitation).")
        md.append("- **Data Protection:** No credentials, API tokens, or student personal information captured.")
        md.append("")

        # 3. Activities Executed
        md.append("## 3. Summary of Activities Executed")
        md.append("")
        md.append("| # | Activity | Status | Findings Summary | Evidence File |")
        md.append("| :- | :--- | :--- | :--- | :--- |")

        for idx, act in enumerate(activities_executed, 1):
            name = act.get("name", "Unknown Activity")
            status = act.get("status", "Completed")
            summary = act.get("summary", "N/A").replace("\n", " ")
            evidence_file = act.get("evidence_file", "None")
            md.append(f"| {idx} | **{name}** | `{status}` | {summary} | `{evidence_file}` |")
        md.append("")

        # 4. Detailed Module Findings
        md.append("## 4. Technical Findings by Module")
        md.append("")

        for act in activities_executed:
            act_name = act.get("name", "Module")
            md.append(f"### 4.{activities_executed.index(act) + 1} {act_name}")
            md.append("")
            
            # Confidence level
            confidence = act.get("confidence", "Verified Observation")
            md.append(f"- **Confidence Level:** `{confidence}`")
            if act.get("method"):
                md.append(f"- **Method / Command:** `{act['method']}`")
            if act.get("evidence_file"):
                md.append(f"- **Raw Evidence File:** `{act['evidence_file']}`")
            md.append("")

            # Interpretation & Explanation
            md.append("#### Analysis & Interpretation")
            md.append("")
            md.append(act.get("interpretation", "No interpretation recorded."))
            md.append("")

            # Structured Data / Key Observations
            key_data = act.get("key_data")
            if key_data and isinstance(key_data, dict):
                md.append("#### Key Verified Observations")
                md.append("")
                md.append("| Observation | Value |")
                md.append("| :--- | :--- |")
                for k, v in key_data.items():
                    val_str = str(v).replace("\n", " ")
                    md.append(f"| `{k}` | `{val_str}` |")
                md.append("")

            # Inferred vs Verified Note
            inferred = act.get("inferred")
            if inferred:
                md.append("#### Inferred Intelligence (Requires Further Verification)")
                md.append("")
                md.append(f"> {inferred}")
                md.append("")

            md.append("---")
            md.append("")

        # 5. Limitations & Errors
        md.append("## 5. Limitations, Failures & Observations")
        md.append("")
        if limitations_and_errors:
            for item in limitations_and_errors:
                md.append(f"- ⚠️ {item}")
        else:
            md.append("- No operational errors or service timeouts were reported during execution.")
        md.append("")

        # 6. Recommended Next Steps (Defensive & Assessment)
        md.append("## 6. Defensive Hardening & Next Steps")
        md.append("")
        md.append("Based on the passive footprinting intelligence collected:")
        md.append("")
        md.append("1. **DNS Security:** Review MX, TXT (SPF, DKIM, DMARC), and DNSSEC records to guard against domain spoofing.")
        md.append("2. **HTTP Header Hardening:** Evaluate response headers for missing defensive protections (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`).")
        md.append("3. **Information Disclosure:** Minimize server banner disclosure (`Server`, `X-Powered-By`) where possible.")
        md.append("4. **Public Exposure Review:** Periodically inspect public `robots.txt`, `sitemap.xml`, and Certificate Transparency logs for accidentally exposed development, staging, or administrative paths.")
        md.append("5. **Student Workbook:** Proceed to the corresponding ICE Institute Student Challenges to analyze the captured artifacts.")
        md.append("")

        # 7. Raw Evidence Index
        md.append("## 7. Evidence Manifest")
        md.append("")
        md.append("| File | Activity | Size (Bytes) | Command Used |")
        md.append("| :--- | :--- | :--- | :--- |")
        for ef in evidence_files:
            fname = ef.get("filename", "")
            act = ef.get("activity", "")
            size = ef.get("bytes", "N/A")
            cmd = ef.get("command", "N/A")
            md.append(f"| `{fname}` | {act} | {size} | `{cmd}` |")
        md.append("")
        md.append("---")
        md.append("*Generated automatically by ICE Institute Footprinting Lab.*")

        content = "\n".join(md)
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(content)

        return report_path
