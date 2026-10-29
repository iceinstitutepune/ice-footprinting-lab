"""
Scope validation and policy enforcement module for ICE Institute Footprinting Lab.
Guarantees that reconnaissance activities adhere to authorized targets,
predefined testing scopes, and supports dynamic target registration.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})+$"
)

# Base path of the repository
BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = BASE_DIR / "config"
TARGETS_DIR = CONFIG_DIR / "targets"
SETTINGS_FILE = CONFIG_DIR / "settings.json"


class ScopeViolationError(Exception):
    """Raised when an operation violates authorized target scope."""
    pass


class InvalidDomainError(Exception):
    """Raised when an input domain name fails syntax validation."""
    pass


@dataclass
class TargetScope:
    domain: str
    target_name: str
    authorization_status: str
    scope_reference: str
    approved_hostnames: List[str]
    excluded_hosts: List[str]
    permitted_activities: List[str]
    prohibited_activities: List[str]
    request_limits: Dict[str, Any]
    testing_window: Dict[str, Any]
    notes: str = ""

    def is_hostname_approved(self, hostname: str) -> bool:
        """Check if a specific hostname or subdomain is authorized."""
        clean_host = hostname.strip().lower()
        if clean_host in [h.lower() for h in self.excluded_hosts]:
            return False
        # If approved_hostnames contains root or wildcard or specific host
        approved_lower = [h.lower() for h in self.approved_hostnames]
        if clean_host in approved_lower:
            return True
        # If any subdomain of target is allowed
        if f"*.{self.domain.lower()}" in approved_lower:
            return clean_host.endswith(f".{self.domain.lower()}")
        return False

    def is_activity_permitted(self, activity_key: str) -> bool:
        """Check if a specific reconnaissance activity is authorized."""
        # Passive subdomain discovery is permitted globally
        if activity_key == "subdomains":
            return True
        if activity_key in self.prohibited_activities:
            return False
        return activity_key in self.permitted_activities


class ScopeManager:
    """Manages allowlist and target scopes."""

    def __init__(self, config_dir: Optional[Path] = None):
        self.config_dir = config_dir or CONFIG_DIR
        self.targets_dir = self.config_dir / "targets"
        self.settings_file = self.config_dir / "settings.json"
        self._settings: Dict[str, Any] = {}
        self._targets: Dict[str, TargetScope] = {}
        self.reload()

    def reload(self) -> None:
        """Reload configuration and target scopes from disk."""
        self._load_settings()
        self._load_targets()

    def _load_settings(self) -> None:
        if self.settings_file.exists():
            with open(self.settings_file, "r", encoding="utf-8") as f:
                self._settings = json.load(f)
        else:
            self._settings = {
                "lab_name": "ICE INSTITUTE — FOOTPRINTING LAB",
                "allowlist": [
                    "fortunityacademy.com",
                    "growbrite.in",
                    "asquareclasses.com",
                    "iceinstitute.in"
                ],
                "default_timeout_seconds": 12,
                "rate_limit_delay_seconds": 1.0
            }

    def _load_targets(self) -> None:
        self._targets = {}
        if not self.targets_dir.exists():
            self.targets_dir.mkdir(parents=True, exist_ok=True)
            return

        for filepath in self.targets_dir.glob("*.json"):
            try:
                with open(filepath, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    domain = data.get("domain", "").strip().lower()
                    if domain:
                        self._targets[domain] = TargetScope(
                            domain=domain,
                            target_name=data.get("target_name", domain),
                            authorization_status=data.get("authorization_status", "Unknown"),
                            scope_reference=data.get("scope_reference", "N/A"),
                            approved_hostnames=data.get("approved_hostnames", [domain]),
                            excluded_hosts=data.get("excluded_hosts", []),
                            permitted_activities=data.get("permitted_activities", []),
                            prohibited_activities=data.get("prohibited_activities", []),
                            request_limits=data.get("request_limits", {}),
                            testing_window=data.get("testing_window", {}),
                            notes=data.get("notes", "")
                        )
            except Exception:
                continue

    @property
    def allowlist(self) -> List[str]:
        """Return the list of allowed root domains."""
        return list(self._settings.get("allowlist", []))

    @property
    def settings(self) -> Dict[str, Any]:
        return self._settings

    @staticmethod
    def validate_domain_syntax(domain: str) -> str:
        """
        Validate domain syntax rigorously to prevent shell injection,
        directory traversal, or malformed queries.
        """
        if not isinstance(domain, str):
            raise InvalidDomainError(f"Expected domain string, got {type(domain).__name__}")
        
        domain = domain.strip().lower()

        # Check blacklist of characters that should NEVER appear in a domain
        dangerous_chars = set(";&|`$<>\\\"'/\n\r\t\x00")
        if any(c in domain for c in dangerous_chars):
            raise InvalidDomainError("Domain contains illegal control/shell characters or slashes")

        if not domain or len(domain) > 253:
            raise InvalidDomainError(f"Domain length invalid: '{domain}'")

        if not DOMAIN_REGEX.match(domain):
            raise InvalidDomainError(
                f"Domain contains invalid characters or bad formatting: '{domain}'. "
                f"Must be a standard domain name without protocol, slashes, or special symbols."
            )

        return domain

    def is_allowed_target(self, domain: str) -> bool:
        """Check if the domain is explicitly allowed in configuration."""
        clean_domain = domain.strip().lower()
        return clean_domain in [d.lower() for d in self.allowlist]

    def add_custom_target(self, raw_domain: str, target_name: Optional[str] = None) -> TargetScope:
        """
        Dynamically add any custom target domain to the allowlist and generate
        a safe passive reconnaissance scope configuration for it.
        """
        clean_domain = self.validate_domain_syntax(raw_domain)

        # 1. Update settings allowlist if not already present
        if clean_domain not in [d.lower() for d in self.allowlist]:
            if "allowlist" not in self._settings:
                self._settings["allowlist"] = []
            self._settings["allowlist"].append(clean_domain)
            try:
                with open(self.settings_file, "w", encoding="utf-8") as f:
                    json.dump(self._settings, f, indent=2)
            except Exception:
                pass

        # 2. Check if scope JSON already exists; if not, create safe default scope
        target_file = self.targets_dir / f"{clean_domain}.json"
        if not target_file.exists():
            scope_data = {
                "domain": clean_domain,
                "target_name": target_name or clean_domain,
                "authorization_status": "Custom User Target",
                "scope_reference": f"ICE-SCOPE-CUSTOM-{clean_domain.upper()[:8]}",
                "testing_window": {
                    "start_time": "00:00:00Z",
                    "end_time": "23:59:59Z",
                    "timezone": "UTC"
                },
                "approved_hostnames": [
                    clean_domain,
                    f"www.{clean_domain}"
                ],
                "excluded_hosts": [],
                "permitted_activities": [
                    "dns_recon",
                    "whois_rdap",
                    "http_headers",
                    "robots_sitemap",
                    "tls_cert",
                    "crt_sh",
                    "tech_detect",
                    "subdomain_passive",
                    "baseline_recon"
                ],
                "prohibited_activities": [
                    "active_subdomain_bruteforce",
                    "port_scanning",
                    "vulnerability_exploitation",
                    "credential_attacks",
                    "dos_load_testing",
                    "directory_bruteforce"
                ],
                "request_limits": {
                    "max_requests_per_minute": 30,
                    "max_concurrent_connections": 2,
                    "request_delay_seconds": 1.0,
                    "timeout_seconds": 12
                },
                "notes": "Custom user-added target domain for passive footprinting and reconnaissance."
            }
            try:
                with open(target_file, "w", encoding="utf-8") as f:
                    json.dump(scope_data, f, indent=2)
            except Exception:
                pass

        # 3. Reload targets and return TargetScope
        self._load_targets()
        if clean_domain in self._targets:
            return self._targets[clean_domain]

        # In-memory fallback if disk write failed
        scope = TargetScope(
            domain=clean_domain,
            target_name=target_name or clean_domain,
            authorization_status="Custom User Target",
            scope_reference=f"ICE-SCOPE-CUSTOM-{clean_domain.upper()[:8]}",
            approved_hostnames=[clean_domain, f"www.{clean_domain}"],
            excluded_hosts=[],
            permitted_activities=[
                "dns_recon", "whois_rdap", "http_headers", "robots_sitemap",
                "tls_cert", "crt_sh", "tech_detect", "subdomain_passive", "baseline_recon"
            ],
            prohibited_activities=[
                "active_subdomain_bruteforce", "port_scanning", "vulnerability_exploitation",
                "credential_attacks", "dos_load_testing", "directory_bruteforce"
            ],
            request_limits={"max_requests_per_minute": 30, "request_delay_seconds": 1.0, "timeout_seconds": 12},
            testing_window={"start_time": "00:00:00Z", "end_time": "23:59:59Z", "timezone": "UTC"},
            notes="Custom user-added target domain for passive footprinting and reconnaissance."
        )
        self._targets[clean_domain] = scope
        return scope

    def get_target_scope(self, domain: str) -> TargetScope:
        """Retrieve target scope. Raises ScopeViolationError if domain not authorized."""
        clean_domain = self.validate_domain_syntax(domain)
        if not self.is_allowed_target(clean_domain):
            raise ScopeViolationError(
                f"Domain '{clean_domain}' is NOT in the authorized lab allowlist! "
                f"Allowed targets: {', '.join(self.allowlist)}"
            )

        if clean_domain not in self._targets:
            # If in allowlist but scope file missing, generate safe default scope
            return self.add_custom_target(clean_domain)

        return self._targets[clean_domain]

    def enforce_activity(self, domain: str, activity_key: str) -> TargetScope:
        """Verify target and ensure requested activity is permitted."""
        scope = self.get_target_scope(domain)
        if not scope.is_activity_permitted(activity_key):
            raise ScopeViolationError(
                f"Activity '{activity_key}' is PROHIBITED or not authorized for target '{domain}'. "
                f"Permitted activities: {', '.join(scope.permitted_activities)}"
            )
        return scope
