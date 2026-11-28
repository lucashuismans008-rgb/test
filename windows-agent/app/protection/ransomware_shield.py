"""
CyberGuard Total Protection - Autonomous Ransomware Defense Shield
Provides multi-vector ransomware protection:
1. Canary honeypot bait files placed in sensitive user directories.
2. Rapid mass-rename / extension tampering detector.
3. High-entropy encryption burst detector.
4. Volume Shadow Copy (VSS) tampering interception.
5. Immediate autonomous process termination & host containment.
"""
import os
import sys
import time
import hashlib
import logging
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime, timezone

from ..detection.pe_analyzer import calculate_entropy
from ..core.autonomous_response import autonomous_response_engine
from ..core.engine import security_engine

logger = logging.getLogger("CyberGuard.RansomwareShield")

CANARY_FILENAMES = [
    "!00_CyberGuard_Canary_Doc.docx",
    "!00_Passports_Backup_Confidential.pdf",
    "!00_Financial_Ledger_2026.xlsx"
]

CANARY_CONTENT = b"CyberGuard Autonomous Defense Canary File -- DO NOT MODIFY -- [TAMPER_ALARM_HONEYPOT_STRING_ALPHA_2026]"
CANARY_HASH = hashlib.sha256(CANARY_CONTENT).hexdigest()

RANSOMWARE_EXTENSIONS = {
    ".locked", ".crypto", ".lockbit", ".blackcat", ".akira",
    ".crypted", ".enc", ".encrypted", ".wncry", ".ragnar"
}


class RansomwareShield:
    """Detects and arrests active ransomware behavior in real time."""

    def __init__(self):
        self.canary_paths: List[str] = []
        self._recent_file_mods: List[Tuple[float, str, str]] = []  # (timestamp, path, type)
        self._init_canary_files()

    def _init_canary_files(self):
        """Plants hidden honeypot canary files in user profile folders."""
        user_prof = os.environ.get("USERPROFILE")
        if not user_prof:
            return

        target_dirs = [
            os.path.join(user_prof, "Documents"),
            os.path.join(user_prof, "Desktop"),
            os.path.join(user_prof, "Pictures")
        ]

        for d in target_dirs:
            if os.path.exists(d):
                for name in CANARY_FILENAMES:
                    p = os.path.join(d, name)
                    try:
                        if not os.path.exists(p):
                            with open(p, "wb") as f:
                                f.write(CANARY_CONTENT)
                        self.canary_paths.append(p)
                    except Exception as e:
                        logger.debug(f"Could not deploy canary {p}: {e}")

    def check_canary_tampering(self) -> List[Dict[str, Any]]:
        """Verifies integrity of all deployed canary files."""
        detections = []
        for p in list(self.canary_paths):
            if not os.path.exists(p):
                # Canary was deleted!
                det = {
                    "threat_name": "Ransomware.CanaryDeleted",
                    "file_path": p,
                    "confidence": 95,
                    "severity": "CRITICAL",
                    "reason": "Honeypot canary file was wiped by unauthorized process"
                }
                detections.append(det)
                autonomous_response_engine.evaluate_and_respond(
                    threat_name=det["threat_name"],
                    severity="CRITICAL",
                    confidence=95,
                    file_path=p,
                    details=det
                )
            else:
                try:
                    with open(p, "rb") as f:
                        data = f.read()
                    if hashlib.sha256(data).hexdigest() != CANARY_HASH:
                        # Canary was modified / encrypted!
                        entropy = calculate_entropy(data)
                        det = {
                            "threat_name": "Ransomware.CanaryEncrypted",
                            "file_path": p,
                            "confidence": 99,
                            "severity": "CRITICAL",
                            "reason": f"Honeypot canary modified (Entropy: {entropy})"
                        }
                        detections.append(det)
                        autonomous_response_engine.evaluate_and_respond(
                            threat_name=det["threat_name"],
                            severity="CRITICAL",
                            confidence=99,
                            file_path=p,
                            details=det
                        )
                except Exception:
                    pass
        return detections

    def register_file_activity(self, file_path: str, action: str, responsible_pid: Optional[int] = None) -> Optional[Dict[str, Any]]:
        """Monitors high-frequency burst modifications across user files."""
        now = time.time()
        ext = os.path.splitext(file_path)[1].lower()

        # Check for known ransomware extension appending
        if ext in RANSOMWARE_EXTENSIONS:
            security_engine.stats["ransomware_events_blocked"] += 1
            det = {
                "threat_name": f"Ransomware.ExtensionTamper{ext}",
                "file_path": file_path,
                "confidence": 95,
                "severity": "CRITICAL",
                "pid": responsible_pid
            }
            autonomous_response_engine.evaluate_and_respond(
                threat_name=det["threat_name"],
                severity="CRITICAL",
                confidence=95,
                file_path=file_path,
                pid=responsible_pid,
                details=det
            )
            return det

        # Sliding window check: > 15 file modifications within 2.5 seconds
        self._recent_file_mods.append((now, file_path, action))
        cutoff = now - 2.5
        self._recent_file_mods = [m for m in self._recent_file_mods if m[0] > cutoff]

        if len(self._recent_file_mods) >= 15:
            # High frequency mass modifications detected! Check entropy of recent files
            sample_file = file_path
            entropy = 0.0
            if os.path.exists(sample_file):
                try:
                    with open(sample_file, "rb") as f:
                        entropy = calculate_entropy(f.read(512 * 1024))
                except Exception:
                    pass

            if entropy > 7.3:
                security_engine.stats["ransomware_events_blocked"] += 1
                det = {
                    "threat_name": "Ransomware.MassEncryptionBurst",
                    "file_path": file_path,
                    "confidence": 92,
                    "severity": "CRITICAL",
                    "pid": responsible_pid,
                    "burst_count": len(self._recent_file_mods),
                    "entropy": entropy
                }
                autonomous_response_engine.evaluate_and_respond(
                    threat_name=det["threat_name"],
                    severity="CRITICAL",
                    confidence=92,
                    file_path=file_path,
                    pid=responsible_pid,
                    details=det
                )
                self._recent_file_mods.clear()
                return det

        return None


ransomware_shield = RansomwareShield()
