"""
Base module definitions, safe process execution, and dependency verification.
Enforces security controls: argument array execution (no shell=True), strict timeouts,
output limits, and transparent error handling.
"""

from __future__ import annotations

import abc
import os
import shutil
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ice_recon.evidence import RunSession
from ice_recon.scope import TargetScope


@dataclass
class ReconResult:
    """Standardized result object returned by all reconnaissance modules."""
    module_key: str
    module_name: str
    target_domain: str
    status: str  # "success", "partial", "failed", "skipped"
    commands_run: List[str] = field(default_factory=list)
    raw_output: str = ""
    summary: str = ""
    key_data: Dict[str, Any] = field(default_factory=dict)
    verified_observations: List[Tuple[str, str]] = field(default_factory=list)
    inferred_intelligence: List[str] = field(default_factory=list)
    interpretation: str = ""
    limitations_errors: List[str] = field(default_factory=list)
    evidence_filename: Optional[str] = None
    confidence: str = "Verified Observation"


class BaseReconModule(abc.ABC):
    """Abstract base class for all reconnaissance modules."""

    key: str = "base"
    name: str = "Base Reconnaissance Module"
    description: str = "Generic reconnaissance module."
    required_binaries: List[str] = []

    def __init__(self, timeout: int = 12, user_agent: Optional[str] = None):
        self.timeout = timeout
        self.user_agent = user_agent or (
            "ICE-Institute-Footprinting-Lab/1.0 (Educational Security Research; Kali Linux)"
        )

    def check_dependencies(self) -> Tuple[bool, List[str]]:
        """
        Verify required external system tools are present in PATH.
        Returns (is_satisfied, list_of_missing_tools).
        """
        missing = [bin_name for bin_name in self.required_binaries if not shutil.which(bin_name)]
        return len(missing) == 0, missing

    def get_install_instructions(self, missing: List[str]) -> str:
        """Provide Kali Linux installation advice for missing dependencies."""
        pkg_map = {
            "dig": "dnsutils (or bind9-dnsutils)",
            "whois": "whois",
            "curl": "curl",
            "openssl": "openssl"
        }
        needed_pkgs = [pkg_map.get(m, m) for m in missing]
        pkgs_str = " ".join(needed_pkgs)
        return (
            f"Missing required tool(s): {', '.join(missing)}\n"
            f"To install on Kali Linux, execute:\n"
            f"  sudo apt update && sudo apt install -y {pkgs_str}"
        )

    def run_command_safe(
        self,
        args: List[str],
        timeout: Optional[int] = None,
        max_bytes: int = 1048576
    ) -> Tuple[int, str, str]:
        """
        Execute command with argument array (shell=False) to prevent shell injection.
        Enforces timeout and limits output size.
        """
        t = timeout or self.timeout
        try:
            proc = subprocess.run(
                args,
                shell=False,
                capture_output=True,
                text=True,
                timeout=t,
                errors="replace"
            )
            stdout = proc.stdout[:max_bytes] if proc.stdout else ""
            stderr = proc.stderr[:max_bytes] if proc.stderr else ""
            return proc.returncode, stdout, stderr
        except subprocess.TimeoutExpired:
            return -1, "", f"Execution timed out after {t} seconds."
        except FileNotFoundError:
            return -2, "", f"Binary '{args[0]}' not found on system PATH."
        except Exception as ex:
            return -3, "", f"Subprocess execution error: {str(ex)}"

    def safe_http_get(
        self,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[int] = None,
        max_bytes: int = 524288
    ) -> Tuple[int, Dict[str, str], str, str]:
        """
        Perform a safe, rate-conscious HTTP GET request using Python standard library.
        Returns (status_code, response_headers, response_body, final_url).
        """
        t = timeout or self.timeout
        req_headers = {
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        }
        if headers:
            req_headers.update(headers)

        req = urllib.request.Request(url, headers=req_headers)
        
        # Configure SSL context that verifies certificates by default
        import ssl
        ctx = ssl.create_default_context()

        try:
            with urllib.request.urlopen(req, timeout=t, context=ctx) as response:
                status_code = response.getcode()
                resp_headers = dict(response.info().items())
                body_bytes = response.read(max_bytes)
                body_str = body_bytes.decode("utf-8", errors="replace")
                final_url = response.geturl()
                return status_code, resp_headers, body_str, final_url
        except urllib.error.HTTPError as e:
            resp_headers = dict(e.headers.items()) if e.headers else {}
            body_bytes = e.read(max_bytes) if hasattr(e, "read") else b""
            body_str = body_bytes.decode("utf-8", errors="replace")
            return e.code, resp_headers, body_str, url
        except urllib.error.URLError as e:
            return 0, {}, "", f"Connection failed: {str(e.reason)}"
        except Exception as e:
            return -1, {}, "", f"HTTP error: {str(e)}"

    @abc.abstractmethod
    def execute(
        self,
        domain: str,
        scope: TargetScope,
        session: RunSession
    ) -> ReconResult:
        """Execute reconnaissance module on authorized target within session."""
        pass
