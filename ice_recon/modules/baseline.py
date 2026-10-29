"""
Module 9: Baseline Reconnaissance for ICE Institute Footprinting Lab.
Coordinates the end-to-end execution of all authorized reconnaissance modules
for the selected target, enforces inter-module rate limiting, and generates the final report.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Tuple

from ice_recon.evidence import RunSession
from ice_recon.modules.base import BaseReconModule, ReconResult
from ice_recon.modules.crt_sh import CrtShModule
from ice_recon.modules.dns_recon import DnsReconModule
from ice_recon.modules.http_headers import HttpHeadersModule
from ice_recon.modules.robots_sitemap import RobotsSitemapModule
from ice_recon.modules.subdomains import SubdomainsModule
from ice_recon.modules.tech_detect import TechDetectModule
from ice_recon.modules.tls_cert import TlsCertModule
from ice_recon.modules.whois_rdap import WhoisRdapModule
from ice_recon.reporter import ReportGenerator
from ice_recon.scope import TargetScope
from ice_recon.ui import (
    BOLD,
    BRIGHT_CYAN,
    BRIGHT_GREEN,
    BRIGHT_YELLOW,
    RESET,
    print_info,
    print_section,
    print_success,
    print_warning,
)


class BaselineReconModule(BaseReconModule):
    key = "baseline_recon"
    name = "Baseline Reconnaissance Suite"
    description = "Executes the full suite of authorized passive modules and generates a comprehensive report."
    required_binaries = []

    def __init__(self, timeout: int = 12, rate_limit_delay: float = 1.0):
        super().__init__(timeout=timeout)
        self.rate_limit_delay = rate_limit_delay

    def execute(self, domain: str, scope: TargetScope, session: RunSession) -> ReconResult:
        sub_modules: List[BaseReconModule] = [
            DnsReconModule(timeout=self.timeout),
            WhoisRdapModule(timeout=self.timeout),
            HttpHeadersModule(timeout=self.timeout),
            RobotsSitemapModule(timeout=self.timeout),
            TlsCertModule(timeout=self.timeout),
            CrtShModule(timeout=self.timeout),
            TechDetectModule(timeout=self.timeout),
            SubdomainsModule(timeout=self.timeout)
        ]

        print_section(f"RUNNING BASELINE RECONNAISSANCE: {domain}")
        print_info(f"Target Scope: {scope.scope_reference} | Non-destructive public reconnaissance")
        print_info(f"Executing {len(sub_modules)} modules sequentially with rate limiting...\n")

        activities_executed: List[Dict[str, Any]] = []
        all_limitations: List[str] = []
        commands_run: List[str] = []
        verified_obs: List[Tuple[str, str]] = []
        inferred_intel: List[str] = []
        raw_reports_parts: List[str] = []

        for idx, mod in enumerate(sub_modules, 1):
            # Verify activity permission in scope
            if not scope.is_activity_permitted(mod.key):
                print_warning(f"[{idx}/{len(sub_modules)}] {mod.name}: SKIPPED (Prohibited in scope config)")
                activities_executed.append({
                    "name": mod.name,
                    "status": "Skipped (Out of Scope)",
                    "summary": "Prohibited in scope definition",
                    "evidence_file": "None"
                })
                continue

            print(f"{BOLD}{BRIGHT_CYAN}[{idx}/{len(sub_modules)}]{RESET} Running {BOLD}{mod.name}{RESET}...")
            start_t = time.time()
            try:
                res = mod.execute(domain, scope, session)
                elapsed = time.time() - start_t
                status_color = BRIGHT_GREEN if res.status == "success" else BRIGHT_YELLOW
                print(f"    {status_color}✓ Completed ({res.status}) in {elapsed:.1f}s:{RESET} {res.summary}")

                commands_run.extend(res.commands_run)
                all_limitations.extend(res.limitations_errors)
                verified_obs.extend(res.verified_observations)
                inferred_intel.extend(res.inferred_intelligence)

                activities_executed.append({
                    "name": res.module_name,
                    "status": res.status.capitalize(),
                    "summary": res.summary,
                    "evidence_file": res.evidence_filename or "N/A",
                    "method": "; ".join(res.commands_run[:2]),
                    "confidence": res.confidence,
                    "interpretation": res.interpretation,
                    "key_data": res.key_data,
                    "inferred": " | ".join(res.inferred_intelligence) if res.inferred_intelligence else None
                })
                raw_reports_parts.append(f"=== {res.module_name} Output ===\n{res.raw_output}\n")
            except Exception as e:
                print_warning(f"    Error in {mod.name}: {e}")
                all_limitations.append(f"Module {mod.name} failed with unhandled exception: {e}")
                activities_executed.append({
                    "name": mod.name,
                    "status": "Failed",
                    "summary": f"Exception: {str(e)[:80]}",
                    "evidence_file": "N/A"
                })

            # Respect rate limit
            if idx < len(sub_modules):
                time.sleep(self.rate_limit_delay)

        # Generate final consolidated report
        reporter = ReportGenerator()
        report_path = reporter.generate_report(
            domain=domain,
            target_name=scope.target_name,
            scope_reference=scope.scope_reference,
            timestamp_slug=session.timestamp_slug,
            timestamp_iso=session.timestamp_iso,
            activities_executed=activities_executed,
            limitations_and_errors=all_limitations,
            evidence_files=session.artifacts,
            notes=scope.notes
        )

        full_raw = "\n".join(raw_reports_parts)
        session.save_artifact(
            filename="baseline_summary_raw.txt",
            content=full_raw,
            activity=self.name,
            command="Sequential baseline suite",
            notes=f"Aggregated raw output of baseline run for {domain}"
        )

        print_success(f"\nBaseline reconnaissance complete!")
        print_success(f"Report generated: {report_path}")
        print_info(f"Evidence directory: {session.run_dir}")

        interpretation = (
            f"Consolidated baseline footprinting completed across {len(sub_modules)} modules.\n"
            f"Detailed evidence captured and archived. Report written to {report_path.name}."
        )

        return ReconResult(
            module_key=self.key,
            module_name=self.name,
            target_domain=domain,
            status="success",
            commands_run=commands_run,
            raw_output=full_raw,
            summary=f"Executed {len(activities_executed)} modules. Report saved to {report_path.name}.",
            key_data={
                "report_path": str(report_path),
                "evidence_directory": str(session.run_dir),
                "total_modules_executed": len(activities_executed)
            },
            verified_observations=verified_obs,
            inferred_intelligence=inferred_intel,
            interpretation=interpretation,
            limitations_errors=all_limitations,
            evidence_filename=report_path.name,
            confidence="Comprehensive Multi-Source Intelligence Report"
        )
