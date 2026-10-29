"""
Command-line interface and interactive menu loop for ICE Institute Footprinting Lab.
Enforces target selection rules, displays Kali Linux styled menus, handles navigation,
supports dynamic addition of custom target domains, and dispatches reconnaissance modules.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ice_recon.evidence import EvidenceManager, RunSession
from ice_recon.modules.base import BaseReconModule, ReconResult
from ice_recon.modules.baseline import BaselineReconModule
from ice_recon.modules.crt_sh import CrtShModule
from ice_recon.modules.dns_recon import DnsReconModule
from ice_recon.modules.http_headers import HttpHeadersModule
from ice_recon.modules.robots_sitemap import RobotsSitemapModule
from ice_recon.modules.subdomains import SubdomainsModule
from ice_recon.modules.tech_detect import TechDetectModule
from ice_recon.modules.tls_cert import TlsCertModule
from ice_recon.modules.whois_rdap import WhoisRdapModule
from ice_recon.reporter import ReportGenerator
from ice_recon.scope import InvalidDomainError, ScopeManager, ScopeViolationError, TargetScope
from ice_recon.ui import (
    BOLD,
    BRIGHT_CYAN,
    BRIGHT_GREEN,
    BRIGHT_MAGENTA,
    BRIGHT_WHITE,
    BRIGHT_YELLOW,
    CYAN,
    DIM,
    GREEN,
    RED,
    RESET,
    YELLOW,
    clear_screen,
    format_table,
    pause,
    print_banner,
    print_command,
    print_error,
    print_info,
    print_menu,
    print_observation,
    print_section,
    print_success,
    print_target_banner,
    print_warning,
    prompt_choice,
)


class LabApplication:
    """Main application controller for ICE Footprinting Lab."""

    def __init__(self, config_dir: Optional[Path] = None):
        self.scope_manager = ScopeManager(config_dir=config_dir)
        self.evidence_manager = EvidenceManager()
        self.report_generator = ReportGenerator()
        self.active_domain: Optional[str] = None
        self.active_scope: Optional[TargetScope] = None

        # Module registry
        self.modules: Dict[str, BaseReconModule] = {
            "1": DnsReconModule(),
            "2": WhoisRdapModule(),
            "3": HttpHeadersModule(),
            "4": RobotsSitemapModule(),
            "5": TlsCertModule(),
            "6": CrtShModule(),
            "7": TechDetectModule(),
            "8": SubdomainsModule(),
            "9": BaselineReconModule()
        }

    def run(self) -> None:
        """Main entry point. Runs target selection, then activity loop."""
        clear_screen()
        print_banner()

        while True:
            # Step 1: Select Target
            target = self.select_target_menu()
            if not target:
                self._exit_lab()
                break

            self.active_domain = target
            try:
                self.active_scope = self.scope_manager.get_target_scope(self.active_domain)
            except (ScopeViolationError, InvalidDomainError) as e:
                print_error(f"Scope Configuration Error: {e}")
                pause()
                continue

            # Step 2: Activity loop for selected target
            switch_target = self.target_activity_loop()
            if not switch_target:
                self._exit_lab()
                break

    def select_target_menu(self) -> Optional[str]:
        """
        Display interactive target selection menu containing approved allowlist domains
        and an option to add any custom target domain.
        Returns the selected domain string or None if user chooses to exit.
        """
        while True:
            targets = self.scope_manager.allowlist
            menu_options: List[Tuple[str, str]] = []

            for idx, domain in enumerate(targets, 1):
                menu_options.append((str(idx), domain))
            
            add_custom_key = str(len(targets) + 1)
            menu_options.append((add_custom_key, "Add any target domain (Custom)"))
            menu_options.append(("0", "Exit"))

            print_menu("ICE INSTITUTE — FOOTPRINTING LAB\n\nSelect Target:", menu_options)
            print_info("Critical Rule: Select a target domain for authorized reconnaissance.")

            valid_keys = [str(i) for i in range(len(targets) + 2)]
            choice = prompt_choice("Select Target", valid_keys)

            if choice == "0":
                return None

            if choice == add_custom_key:
                new_domain = self.prompt_add_custom_domain()
                if new_domain:
                    return new_domain
                continue

            selected_idx = int(choice) - 1
            if 0 <= selected_idx < len(targets):
                selected_domain = targets[selected_idx]
                print_success(f"Selected target: {selected_domain}")
                return selected_domain

    def prompt_add_custom_domain(self) -> Optional[str]:
        """Prompt user for custom target domain with strict syntax validation."""
        print_section("ADD TARGET DOMAIN")
        print_info("Enter any target domain to add to the laboratory (e.g., example.com)")
        try:
            raw = input(f"{BOLD}{BRIGHT_WHITE}Enter Target Domain > {RESET}").strip()
            if not raw:
                print_warning("No domain entered. Returning to menu...")
                return None
            clean_domain = self.scope_manager.validate_domain_syntax(raw)
            scope = self.scope_manager.add_custom_target(clean_domain)
            print_success(f"Target '{clean_domain}' added successfully with safe scope '{scope.scope_reference}'!")
            return clean_domain
        except InvalidDomainError as e:
            print_error(f"Invalid domain syntax: {e}")
            pause()
            return None
        except Exception as e:
            print_error(f"Error adding target: {e}")
            pause()
            return None

    def target_activity_loop(self) -> bool:
        """
        Display activity menu for the active target.
        Returns True if user wishes to change target, False if user chooses to exit.
        """
        assert self.active_domain is not None
        assert self.active_scope is not None

        activity_options = [
            ("1", "DNS reconnaissance"),
            ("2", "WHOIS / RDAP information"),
            ("3", "HTTP headers and redirects"),
            ("4", "robots.txt and sitemap analysis"),
            ("5", "TLS certificate analysis"),
            ("6", "Public certificate-transparency information"),
            ("7", "Website technology identification"),
            ("8", "Passive subdomain discovery (Unrestricted OSINT)"),
            ("9", "Run baseline reconnaissance for the selected domain"),
            ("10", "View saved evidence and reports"),
            ("11", "Change target"),
            ("0", "Exit")
        ]

        valid_keys = [str(i) for i in range(12)]

        while True:
            print_target_banner(
                domain=self.active_domain,
                scope_reference=self.active_scope.scope_reference,
                target_name=self.active_scope.target_name
            )
            print_menu("Activity Menu:", activity_options)

            choice = prompt_choice("Select Activity", valid_keys)

            if choice == "0":
                return False
            elif choice == "11":
                print_info("Returning to target selection menu...")
                self.active_domain = None
                self.active_scope = None
                return True
            elif choice == "10":
                self.view_evidence_menu()
            elif choice in self.modules:
                self.execute_module(choice)
            else:
                print_error("Invalid option.")

    def execute_module(self, choice_key: str) -> None:
        """Run the selected module safely within a new or existing evidence session."""
        assert self.active_domain is not None
        assert self.active_scope is not None

        module = self.modules[choice_key]
        print_section(f"EXECUTING: {module.name}")

        # Scope enforcement (Module 8 runs without authorization restrictions)
        if choice_key != "8" and not self.active_scope.is_activity_permitted(module.key):
            print_error(f"Activity '{module.name}' is NOT permitted under scope '{self.active_scope.scope_reference}'!")
            pause()
            return

        # Check dependencies
        satisfied, missing = module.check_dependencies()
        if not satisfied:
            print_warning(module.get_install_instructions(missing))
            print_info("You can continue with built-in fallbacks or install the missing tools.")

        # Create session
        session = self.evidence_manager.create_run_session(
            domain=self.active_domain,
            scope_reference=self.active_scope.scope_reference
        )

        print_info(f"Initialized evidence run: {session.run_dir.name}")
        print_info(f"Executing commands (strictly passive, rate-limited)...")

        try:
            res: ReconResult = module.execute(self.active_domain, self.active_scope, session)
            self._display_module_results(res, session)
        except Exception as e:
            print_error(f"Execution error in {module.name}: {e}")

        pause("Press Enter to return to activity menu...")

    def _display_module_results(self, res: ReconResult, session: RunSession) -> None:
        """Render detailed module results on terminal."""
        print_section(f"RESULTS: {res.module_name}")
        print(f"Status: {BOLD}{GREEN if res.status == 'success' else YELLOW}{res.status.upper()}{RESET}")
        print(f"Confidence: {BOLD}{CYAN}{res.confidence}{RESET}")

        if res.commands_run:
            print("\n" + BOLD + "Commands / Operations Executed:" + RESET)
            for cmd in res.commands_run[:4]:
                print_command(cmd)

        if res.verified_observations:
            print("\n" + BOLD + "Verified Observations:" + RESET)
            for label, val in res.verified_observations:
                print_observation(label, val, verified=True)

        if res.inferred_intelligence:
            print("\n" + BOLD + "Inferred Intelligence / Analysis:" + RESET)
            for inf in res.inferred_intelligence:
                print(f"  {YELLOW}▶{RESET} {inf}")

        if res.interpretation:
            print("\n" + BOLD + "Beginner-Friendly Explanation:" + RESET)
            for line in res.interpretation.splitlines():
                print(f"  {DIM}{line}{RESET}")

        if res.limitations_errors:
            print("\n" + BOLD + "Limitations & Errors Encountered:" + RESET)
            for lim in res.limitations_errors:
                print(f"  {RED}⚠{RESET} {lim}")

        if res.evidence_filename:
            print_success(f"\nSaved raw evidence: {session.run_dir / res.evidence_filename}")

    def view_evidence_menu(self) -> None:
        """Display saved evidence and reports for inspection."""
        assert self.active_domain is not None
        print_section(f"SAVED EVIDENCE & REPORTS: {self.active_domain}")

        runs = self.evidence_manager.list_target_runs(self.active_domain)
        if not runs:
            print_warning(f"No evidence runs found yet for target '{self.active_domain}'.")
            print_info("Run one or more reconnaissance activities to collect evidence.")
            pause()
            return

        print_info(f"Found {len(runs)} past execution session(s):")
        rows = []
        for idx, run_dir in enumerate(runs[:10], 1):
            file_count = len(list(run_dir.glob("*")))
            rows.append([str(idx), run_dir.name, str(file_count), str(run_dir)])

        table_str = format_table(["#", "Run Timestamp", "Files", "Directory"], rows)
        print("\n" + table_str)

        # Check for reports
        reports_dir = self.report_generator.base_dir
        matching_reports = sorted(list(reports_dir.glob(f"footprinting-report-{self.active_domain}-*.md")), reverse=True)
        if matching_reports:
            print(f"\n{BOLD}{BRIGHT_GREEN}Generated Markdown Reports ({len(matching_reports)}):{RESET}")
            for r in matching_reports[:5]:
                print(f"  📄 {r.name}  ({r.stat().st_size} bytes)")
                print(f"     Path: {r}")

        pause("Press Enter to return to activity menu...")

    def _exit_lab(self) -> None:
        print(f"\n{BOLD}{BRIGHT_CYAN}Exiting ICE Institute Footprinting Lab. Thank you!{RESET}\n")


def main() -> None:
    """CLI entrypoint."""
    parser = argparse.ArgumentParser(
        description="ICE Institute Footprinting & Reconnaissance Lab (Kali Linux Edition)"
    )
    parser.add_argument(
        "--target",
        type=str,
        help="Pre-select or add a target domain for analysis."
    )
    parser.add_argument(
        "--config-dir",
        type=str,
        help="Path to custom configuration directory."
    )
    args = parser.parse_args()

    cfg_path = Path(args.config_dir) if args.config_dir else None
    app = LabApplication(config_dir=cfg_path)

    if args.target:
        try:
            clean = app.scope_manager.validate_domain_syntax(args.target)
            if not app.scope_manager.is_allowed_target(clean):
                print_info(f"Adding '{clean}' as custom target domain...")
                app.scope_manager.add_custom_target(clean)
            app.active_domain = clean
            app.active_scope = app.scope_manager.get_target_scope(clean)
            app.target_activity_loop()
        except Exception as e:
            print_error(f"Initialization error: {e}")
            sys.exit(1)
    else:
        app.run()


if __name__ == "__main__":
    main()
