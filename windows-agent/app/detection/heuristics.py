"""
CyberGuard Total Protection - Script & Behavioral Heuristics Engine
Detects malicious PowerShell, Batch, VBScript, and JavaScript patterns,
downloaders, reverse shells, and persistence installation techniques.
"""
import re
import os
import logging
from typing import Dict, Any, Optional, List, Tuple
from .signatures import ThreatDetectionRecord
from datetime import datetime, timezone

logger = logging.getLogger("CyberGuard.Heuristics")

# Malicious script indicator regex patterns
SCRIPT_PATTERNS = [
    # PowerShell Obfuscation & Downloaders
    (r"(?i)(DownloadString|DownloadFile)\s*\(\s*['\"]https?:\/\/", "Heuristic.Script.WebDownloader", "HIGH", 85),
    (r"(?i)powershell(\.exe)?\s+.*-(enc|encodedcommand)\s+[A-Za-z0-9+/=]{40,}", "Heuristic.PowerShell.EncodedCommand", "HIGH", 90),
    (r"(?i)IEX\s*\(\s*(New-Object\s+Net\.WebClient|irm|curl)", "Heuristic.PowerShell.IEXDownloadCradle", "CRITICAL", 95),
    (r"(?i)\[System\.Reflection\.Assembly\]::Load\s*\(", "Heuristic.PowerShell.ReflectiveAssemblyLoad", "HIGH", 85),
    (r"(?i)Invoke-Mimikatz|Invoke-ReflectivePEInjection", "Heuristic.PowerShell.OffensiveToolArtifact", "CRITICAL", 98),
    # Batch / Command Line Destruction & Tampering
    (r"(?i)vssadmin\s+delete\s+shadows", "Heuristic.Ransomware.ShadowCopyPurge", "CRITICAL", 100),
    (r"(?i)wbadmin\s+delete\s+catalog", "Heuristic.Ransomware.BackupTamper", "CRITICAL", 95),
    (r"(?i)bcdedit(\.exe)?\s+.*recoveryenabled\s+no", "Heuristic.Ransomware.RecoveryDisable", "CRITICAL", 95),
    (r"(?i)reg\s+add\s+.*\\CurrentVersion\\Run\s+.*(cmd|powershell|cscript)", "Heuristic.Persistence.RunKeyInjection", "HIGH", 80),
    # VBS / JS Obfuscation & Drops
    (r"(?i)WScript\.Shell.*\.Run\s*\(.*(powershell|cmd\.exe|bitsadmin)", "Heuristic.Script.LivingOffTheLandSpawn", "HIGH", 85),
    (r"(?i)ActiveXObject\s*\(\s*['\"]WScript\.Shell['\"]\s*\)\.Run", "Heuristic.JS.ActiveXShellSpawn", "HIGH", 85),
]


class HeuristicEngine:
    """Analyzes text-based script files and binaries using pattern heuristics and structural indicators."""

    def analyze_script(self, file_path: str, content_str: str, sha256: str) -> Optional[ThreatDetectionRecord]:
        matches = []
        max_severity = "LOW"
        highest_confidence = 0
        primary_threat = "Heuristic.SuspiciousScript"

        for pattern, threat_name, severity, confidence in SCRIPT_PATTERNS:
            if re.search(pattern, content_str):
                matches.append(threat_name)
                if confidence > highest_confidence:
                    highest_confidence = confidence
                    primary_threat = threat_name
                    max_severity = severity

        if matches:
            return ThreatDetectionRecord(
                threat_name=primary_threat,
                file_path=file_path,
                sha256=sha256,
                detection_method="HEURISTIC",
                severity=max_severity,
                confidence=highest_confidence,
                timestamp=datetime.now(timezone.utc).isoformat(),
                recommended_response="QUARANTINE" if max_severity in ("CRITICAL", "HIGH") else "NOTIFY",
                details={
                    "matched_heuristics": matches,
                    "indicators_count": len(matches)
                }
            )

        return None


heuristic_engine = HeuristicEngine()
