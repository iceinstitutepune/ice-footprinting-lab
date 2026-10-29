"""
Evidence collection and artifact management module for ICE Institute Footprinting Lab.
Saves raw tool outputs, command transcripts, and structured artifacts per target and execution run.
"""

from __future__ import annotations

import datetime
import json
from pathlib import Path
from typing import Any, Dict, List, Optional


class EvidenceManager:
    """Manages raw evidence capture organized by target and timestamp."""

    def __init__(self, base_evidence_dir: Optional[Path] = None):
        if base_evidence_dir is None:
            # Default to repo root / evidence
            repo_root = Path(__file__).resolve().parent.parent
            self.base_dir = repo_root / "evidence"
        else:
            self.base_dir = Path(base_evidence_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def create_run_session(self, domain: str, scope_reference: str) -> "RunSession":
        """Start a new evidence session for a given domain."""
        utc_now = datetime.datetime.now(datetime.timezone.utc)
        timestamp_slug = utc_now.strftime("%Y%m%d_%H%M%SZ")
        run_dir = self.base_dir / domain / timestamp_slug
        run_dir.mkdir(parents=True, exist_ok=True)
        return RunSession(
            domain=domain,
            scope_reference=scope_reference,
            timestamp_slug=timestamp_slug,
            timestamp_iso=utc_now.isoformat(),
            run_dir=run_dir
        )

    def list_target_runs(self, domain: str) -> List[Path]:
        """List all past run directories for a specific domain, newest first."""
        target_dir = self.base_dir / domain
        if not target_dir.exists():
            return []
        runs = [p for p in target_dir.iterdir() if p.is_dir()]
        return sorted(runs, reverse=True)

    def list_all_evidence(self) -> Dict[str, List[str]]:
        """Return a mapping of domain -> list of run timestamps."""
        result: Dict[str, List[str]] = {}
        if not self.base_dir.exists():
            return result
        for d in self.base_dir.iterdir():
            if d.is_dir() and not d.name.startswith("."):
                runs = sorted([r.name for r in d.iterdir() if r.is_dir()], reverse=True)
                if runs:
                    result[d.name] = runs
        return result


class RunSession:
    """Represents a single reconnaissance execution run."""

    def __init__(
        self,
        domain: str,
        scope_reference: str,
        timestamp_slug: str,
        timestamp_iso: str,
        run_dir: Path
    ):
        self.domain = domain
        self.scope_reference = scope_reference
        self.timestamp_slug = timestamp_slug
        self.timestamp_iso = timestamp_iso
        self.run_dir = run_dir
        self.artifacts: List[Dict[str, Any]] = []
        self._init_manifest()

    def _init_manifest(self) -> None:
        manifest = {
            "target": self.domain,
            "scope_reference": self.scope_reference,
            "started_at_utc": self.timestamp_iso,
            "run_directory": str(self.run_dir),
            "artifacts": []
        }
        self._save_manifest(manifest)

    def _save_manifest(self, manifest: Dict[str, Any]) -> None:
        manifest_file = self.run_dir / "manifest.json"
        with open(manifest_file, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)

    def save_artifact(
        self,
        filename: str,
        content: str,
        activity: str,
        command: Optional[str] = None,
        notes: str = ""
    ) -> Path:
        """
        Save raw output text into the session evidence directory.
        Safe against directory traversal in filename.
        """
        safe_filename = Path(filename).name
        target_path = self.run_dir / safe_filename
        
        with open(target_path, "w", encoding="utf-8", errors="replace") as f:
            f.write(content)

        record = {
            "activity": activity,
            "filename": safe_filename,
            "path": str(target_path),
            "command": command or "N/A",
            "saved_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "bytes": len(content.encode("utf-8")),
            "notes": notes
        }
        self.artifacts.append(record)

        # Update manifest
        manifest_file = self.run_dir / "manifest.json"
        if manifest_file.exists():
            try:
                with open(manifest_file, "r", encoding="utf-8") as f:
                    manifest = json.load(f)
                manifest["artifacts"] = self.artifacts
                self._save_manifest(manifest)
            except Exception:
                pass

        return target_path
