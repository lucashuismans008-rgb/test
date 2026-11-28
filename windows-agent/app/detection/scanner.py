"""
CyberGuard Total Protection - Multi-Engine Antivirus & Endpoint Scanner
Supports: Real-Time, Quick, Full, Custom Directory, USB, Startup, Scheduled & Archive scanning.
"""
import os
import sys
import time
import zipfile
import hashlib
import logging
from typing import Dict, Any, Optional, List, Callable, Set, Tuple
from dataclasses import dataclass
from datetime import datetime, timezone

from .signatures import signature_engine, ThreatDetectionRecord
from .pe_analyzer import pe_analyzer
from .heuristics import heuristic_engine
from .yara_engine import yara_scanner
from ..config import config, hash_cache

logger = logging.getLogger("CyberGuard.Scanner")

SCAN_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".msi", ".com", ".scr", ".cpl",
    ".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
    ".zip", ".jar"
}


@dataclass
class ScanSummary:
    scan_type: str
    target_path: str
    start_time: str
    end_time: Optional[str] = None
    files_scanned: int = 0
    threats_detected: int = 0
    errors: int = 0
    detections: List[Dict[str, Any]] = None
    status: str = "IN_PROGRESS"  # IN_PROGRESS, COMPLETED, CANCELLED, FAILED

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scan_type": self.scan_type,
            "target_path": self.target_path,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "files_scanned": self.files_scanned,
            "threats_detected": self.threats_detected,
            "errors": self.errors,
            "detections": self.detections or [],
            "status": self.status
        }


def verify_authenticode_signature(file_path: str) -> str:
    """Verifies Microsoft Authenticode digital signature on Windows binaries."""
    if sys.platform != "win32":
        return "UNSIGNED"
    try:
        import subprocess
        cmd = [
            "powershell", "-NoProfile", "-Command",
            f"(Get-AuthenticodeSignature -LiteralPath '{file_path}').Status.ToString()"
        ]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        status = r.stdout.strip()
        if status == "Valid":
            return "VALID_SIGNED"
        elif status in ("NotSigned", "HashMismatch"):
            return status.upper()
        return status or "UNSIGNED"
    except Exception:
        return "UNSIGNED"


class AntivirusScanner:
    """Core multi-stage antivirus scanner coordinating signatures, heuristics, PE analysis and YARA."""

    def __init__(self):
        self._cancel_requested = False
        self._is_scanning = False

    @property
    def is_scanning(self) -> bool:
        return self._is_scanning

    def cancel_scan(self):
        self._cancel_requested = True

    def calculate_file_hash(self, file_path: str) -> Tuple[str, bytes]:
        """Calculates SHA256 of file, returning hash and initial buffer."""
        hasher = hashlib.sha256()
        head_bytes = b""
        with open(file_path, "rb") as f:
            head_bytes = f.read(1024 * 1024)  # First 1MB
            hasher.update(head_bytes)
            while chunk := f.read(1024 * 1024):
                hasher.update(chunk)
        return hasher.hexdigest(), head_bytes

    def scan_file(self, file_path: str) -> Optional[ThreatDetectionRecord]:
        """Executes the complete multi-tier detection pipeline on a single file."""
        if not os.path.isfile(file_path):
            return None

        # Exclusions check
        if config.is_excluded(file_path):
            return None

        # Size check
        try:
            stat = os.stat(file_path)
            file_size_mb = stat.st_size / (1024 * 1024)
            if file_size_mb > config.max_scan_file_size_mb:
                return None
            mtime = stat.st_mtime
        except Exception:
            return None

        # Hash and Cache Check
        try:
            sha256, head_bytes = self.calculate_file_hash(file_path)
        except OSError as oe:
            if getattr(oe, "errno", None) == 22:
                return signature_engine.scan_file(file_path)
            return None
        except Exception:
            return None

        if hash_cache.is_clean(file_path, sha256, mtime):
            return None

        ext = os.path.splitext(file_path)[1].lower()

        # STAGE 1: Exact Signature & Hash Reputation (Fastest)
        sig_threat = signature_engine.scan_file(file_path)
        if sig_threat:
            hash_cache.invalidate(file_path)
            return sig_threat

        # STAGE 2: Compressed Archive Scanning (.zip)
        if ext == ".zip":
            archive_threat = self._scan_archive(file_path)
            if archive_threat:
                return archive_threat

        # STAGE 3: Script Heuristics (.ps1, .bat, .cmd, .vbs, .js)
        if ext in (".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".wsf", ".hta"):
            try:
                with open(file_path, "r", encoding="utf-8", errors="ignore") as sf:
                    content_str = sf.read(5 * 1024 * 1024)
                    heur_threat = heuristic_engine.analyze_script(file_path, content_str, sha256)
                    if heur_threat:
                        hash_cache.invalidate(file_path)
                        return heur_threat
            except Exception:
                pass

        # STAGE 4: PE Structural & Import Anomaly Analysis (.exe, .dll, .sys, .scr)
        if ext in (".exe", ".dll", ".sys", ".scr", ".cpl"):
            # Check Authenticode signature: Valid Microsoft signed binaries are trusted unless explicitly malicious hash
            sig_status = verify_authenticode_signature(file_path)
            if sig_status == "VALID_SIGNED":
                # Known valid signature -> mark clean
                hash_cache.mark_clean(file_path, sha256, mtime)
                return None

            pe_threat = pe_analyzer.analyze_file(file_path, sha256)
            if pe_threat:
                hash_cache.invalidate(file_path)
                return pe_threat

        # STAGE 5: YARA Engine Scanning
        if yara_scanner.is_available:
            yara_threat = yara_scanner.scan_file(file_path, sha256)
            if yara_threat:
                hash_cache.invalidate(file_path)
                return yara_threat

        # File passed all stages cleanly -> cache result
        hash_cache.mark_clean(file_path, sha256, mtime)
        return None

    def _scan_archive(self, zip_path: str) -> Optional[ThreatDetectionRecord]:
        """Inspects compressed ZIP archives safely without unpacking entire contents to disk."""
        try:
            with zipfile.ZipFile(zip_path, 'r') as z:
                for zinfo in z.infolist()[:100]:  # Limit entries to prevent zip bomb
                    if zinfo.file_size > 30 * 1024 * 1024:
                        continue
                    ext = os.path.splitext(zinfo.filename)[1].lower()
                    if ext in SCAN_EXTENSIONS:
                        with z.open(zinfo) as zf:
                            content = zf.read(10 * 1024 * 1024)
                            sha256 = hashlib.sha256(content).hexdigest()
                            threat = signature_engine.scan_buffer(
                                content, f"{zip_path}->{zinfo.filename}", sha256
                            )
                            if threat:
                                return threat
        except Exception as e:
            logger.debug(f"Archive scan notice on {zip_path}: {e}")
        return None

    def run_scan(
        self,
        scan_type: str,
        target_path: Optional[str] = None,
        progress_callback: Optional[Callable[[int, int, str], None]] = None
    ) -> ScanSummary:
        """Executes full, quick, custom or USB on-demand scans."""
        self._cancel_requested = False
        self._is_scanning = True
        summary = ScanSummary(
            scan_type=scan_type,
            target_path=target_path or "System Default",
            start_time=datetime.now(timezone.utc).isoformat(),
            detections=[]
        )

        scan_targets = self._resolve_scan_targets(scan_type, target_path)
        logger.info(f"Starting {scan_type} scan across {len(scan_targets)} root directories")

        files_to_scan = []
        for root_dir in scan_targets:
            if not os.path.exists(root_dir):
                continue
            if os.path.isfile(root_dir):
                files_to_scan.append(root_dir)
                continue
            for root, dirs, files in os.walk(root_dir):
                if self._cancel_requested:
                    break
                for f in files:
                    ext = os.path.splitext(f)[1].lower()
                    if ext in SCAN_EXTENSIONS or scan_type == "FULL_SCAN":
                        files_to_scan.append(os.path.join(root, f))
                        if len(files_to_scan) > 50000 and scan_type != "FULL_SCAN":
                            break

        total_files = len(files_to_scan)

        for i, filepath in enumerate(files_to_scan):
            if self._cancel_requested:
                summary.status = "CANCELLED"
                break

            try:
                threat = self.scan_file(filepath)
                summary.files_scanned += 1
                if threat:
                    summary.threats_detected += 1
                    summary.detections.append(threat.to_dict())
            except Exception as e:
                summary.errors += 1
                logger.debug(f"Error scanning {filepath}: {e}")

            if progress_callback and (i % 20 == 0 or i == total_files - 1):
                progress_callback(i + 1, total_files, filepath)

        if summary.status != "CANCELLED":
            summary.status = "COMPLETED"
        summary.end_time = datetime.now(timezone.utc).isoformat()
        self._is_scanning = False
        hash_cache.save()
        return summary

    def _resolve_scan_targets(self, scan_type: str, custom_path: Optional[str]) -> List[str]:
        if scan_type == "CUSTOM_SCAN" and custom_path:
            return [custom_path]
        elif scan_type == "QUICK_SCAN":
            targets = []
            for env_var in ["USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP"]:
                val = os.environ.get(env_var)
                if val and os.path.exists(val):
                    targets.append(val)
            # Add Windows Startup and Download folders
            user_prof = os.environ.get("USERPROFILE", "")
            if user_prof:
                targets.append(os.path.join(user_prof, "Downloads"))
                targets.append(os.path.join(user_prof, "Desktop"))
            return targets
        elif scan_type == "FULL_SCAN":
            # Scan all available fixed drives on Windows
            drives = []
            for letter in "CDEFGHIJKLMNOPQRSTUVWXYZ":
                drive_path = f"{letter}:\\"
                if os.path.exists(drive_path):
                    drives.append(drive_path)
            return drives or ["C:\\"]
        elif scan_type == "STARTUP_SCAN":
            user_prof = os.environ.get("USERPROFILE", "")
            startup_dirs = [
                os.path.join(user_prof, r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"),
                r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
            ]
            return [d for d in startup_dirs if os.path.exists(d)]
        elif scan_type == "USB_SCAN" and custom_path:
            return [custom_path]
        return [custom_path or "C:\\"]


antivirus_scanner = AntivirusScanner()
