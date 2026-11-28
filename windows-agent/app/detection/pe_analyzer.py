"""
CyberGuard Total Protection - PE (Portable Executable) Binary Analyzer
Analyzes Windows PE structures (EXE, DLL, SYS) for suspicious entropy,
dangerous imports, anomalous section layouts, and packer indicators.
"""
import math
import logging
from typing import Dict, Any, Optional, List, Tuple
from .signatures import ThreatDetectionRecord
from datetime import datetime, timezone

logger = logging.getLogger("CyberGuard.PEAnalyzer")

# Suspicious Windows API imports commonly leveraged by malware, droppers, and injection tools
SUSPICIOUS_IMPORTS = {
    # Process Injection / Hollowing
    "VirtualAllocEx": ("PROCESS_INJECTION", 30),
    "WriteProcessMemory": ("PROCESS_INJECTION", 35),
    "CreateRemoteThread": ("PROCESS_INJECTION", 40),
    "QueueUserAPC": ("PROCESS_INJECTION", 30),
    "SetThreadContext": ("PROCESS_HOLLOWING", 35),
    "NtUnmapViewOfSection": ("PROCESS_HOLLOWING", 40),
    # Keylogging / Spyware
    "SetWindowsHookExA": ("SPYWARE_KEYLOGGER", 35),
    "SetWindowsHookExW": ("SPYWARE_KEYLOGGER", 35),
    "GetAsyncKeyState": ("SPYWARE_KEYLOGGER", 25),
    # Anti-Analysis / Evasion
    "IsDebuggerPresent": ("ANTI_DEBUGGING", 15),
    "CheckRemoteDebuggerPresent": ("ANTI_DEBUGGING", 20),
    # Token & Privilege Manipulation
    "AdjustTokenPrivileges": ("PRIVILEGE_ESCALATION", 25),
    "OpenProcessToken": ("PRIVILEGE_ESCALATION", 15),
}

# Known packer / crypter section names
PACKER_SECTIONS = {".upx0", ".upx1", ".upx2", ".aspack", ".fsg", ".themida", ".vmp0", ".vmp1", ".pack"}


def calculate_entropy(data: bytes) -> float:
    """Calculates Shannon entropy of byte data (0.0 to 8.0). High entropy (> 7.2) indicates packing/encryption."""
    if not data:
        return 0.0
    occ = [0] * 256
    for b in data:
        occ[b] += 1
    entropy = 0.0
    length = len(data)
    for count in occ:
        if count > 0:
            p = count / length
            entropy -= p * math.log2(p)
    return round(entropy, 3)


class PEAnalyzer:
    """Performs deep static inspection on Windows Portable Executables."""

    def analyze_file(self, file_path: str, sha256: str) -> Optional[ThreatDetectionRecord]:
        try:
            import pefile  # type: ignore
        except ImportError:
            logger.debug("pefile library not available; skipping PE deep analysis")
            return None

        try:
            pe = pefile.PE(file_path, fast_load=True)
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            ])
        except Exception:
            # Not a valid PE or corrupted
            return None

        suspicion_score = 0
        indicators = []

        # 1. Inspect Sections & Section Entropy
        total_entropy = 0.0
        section_count = len(pe.sections)
        high_entropy_sections = []

        for sec in pe.sections:
            sec_name = sec.Name.decode("utf-8", errors="ignore").strip("\x00").lower()
            sec_data = sec.get_data()
            sec_entropy = calculate_entropy(sec_data)
            total_entropy += sec_entropy

            # Check for known packer section names
            if sec_name in PACKER_SECTIONS or "upx" in sec_name:
                suspicion_score += 45
                indicators.append(f"Known packer section detected: {sec_name}")

            if sec_entropy > 7.3:
                high_entropy_sections.append(f"{sec_name} (entropy: {sec_entropy})")
                suspicion_score += 25

            # Executable + Writable section (W^X violation)
            chars = sec.Characteristics
            is_exec = bool(chars & 0x20000000)
            is_write = bool(chars & 0x80000000)
            if is_exec and is_write:
                suspicion_score += 35
                indicators.append(f"Writable and Executable section (RWX violation): {sec_name}")

        avg_entropy = round(total_entropy / max(1, section_count), 2)
        if avg_entropy > 7.1:
            suspicion_score += 30
            indicators.append(f"Abnormally high overall binary entropy: {avg_entropy}")

        # 2. Inspect Import Table for dangerous APIs
        found_suspicious_apis = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.name:
                        api_name = imp.name.decode("utf-8", errors="ignore")
                        if api_name in SUSPICIOUS_IMPORTS:
                            category, weight = SUSPICIOUS_IMPORTS[api_name]
                            suspicion_score += weight
                            found_suspicious_apis.append(f"{api_name} [{category}]")

        if len(found_suspicious_apis) >= 3:
            indicators.append(f"Combination of high-risk process injection APIs: {', '.join(found_suspicious_apis[:4])}")

        # 3. Check for Anomalous PE Header Characteristics
        if pe.FILE_HEADER.NumberOfSections > 15:
            suspicion_score += 20
            indicators.append(f"Suspiciously high section count: {pe.FILE_HEADER.NumberOfSections}")

        pe.close()

        # Decision threshold: Never label purely based on 1 weak indicator (requires aggregate score >= 80)
        if suspicion_score >= 80:
            severity = "CRITICAL" if suspicion_score >= 95 else "HIGH"
            threat_name = "Heuristic.Suspicious.PEInjectionPacker" if "RWX" in str(indicators) else "Heuristic.Anomalous.PEBinary"
            
            return ThreatDetectionRecord(
                threat_name=threat_name,
                file_path=file_path,
                sha256=sha256,
                detection_method="PE_ANOMALY",
                severity=severity,
                confidence=min(95, suspicion_score),
                timestamp=datetime.now(timezone.utc).isoformat(),
                recommended_response="QUARANTINE",
                details={
                    "suspicion_score": suspicion_score,
                    "indicators": indicators,
                    "avg_entropy": avg_entropy,
                    "suspicious_apis": found_suspicious_apis[:6]
                }
            )

        return None


pe_analyzer = PEAnalyzer()
