"""
CyberGuard Total Protection - YARA Engine
Compiles and scans files using built-in offensive rules and custom user rules.
"""
import os
import logging
from typing import Dict, Any, Optional, List
from .signatures import ThreatDetectionRecord
from datetime import datetime, timezone

logger = logging.getLogger("CyberGuard.YaraEngine")

BUILTIN_RULES = """
rule CyberGuard_Ransomware_LockBit {
    meta:
        description = "Detects LockBit Ransomware artifacts"
        severity = "CRITICAL"
    strings:
        $s1 = "lockbit" nocase
        $s2 = ".lockbit" nocase
        $s3 = "Restore-My-Files.txt" nocase
    condition:
        2 of them
}

rule CyberGuard_Mimikatz_CredentialDumper {
    meta:
        description = "Detects Mimikatz memory credential extraction artifacts"
        severity = "CRITICAL"
    strings:
        $m1 = "sekurlsa::logonpasswords" nocase
        $m2 = "lsadump::sam" nocase
        $m3 = "privilege::debug" nocase
        $m4 = "Benjamin Delpy" nocase
    condition:
        2 of ($m*)
}

rule CyberGuard_CobaltStrike_Beacon {
    meta:
        description = "Detects Cobalt Strike beacon stagers and artifacts"
        severity = "CRITICAL"
    strings:
        $c1 = "%s as %s\\%s: %d"
        $c2 = "ReflectiveLoader"
        $c3 = "beacon.x64.dll" nocase
    condition:
        2 of them
}

rule CyberGuard_Generic_Webshell {
    meta:
        description = "Detects generic PHP / ASPX webshell execution stubs"
        severity = "HIGH"
    strings:
        $w1 = "eval(base64_decode(" nocase
        $w2 = "shell_exec($_" nocase
        $w3 = "system($_GET" nocase
        $w4 = "passthru($_POST" nocase
    condition:
        1 of them
}
"""

class YaraScanner:
    """Manages compilation of YARA rules and scanning of files."""

    def __init__(self):
        self._compiled_rules = None
        self._available = False
        self._init_rules()

    def _init_rules(self):
        try:
            import yara  # type: ignore
            self._compiled_rules = yara.compile(source=BUILTIN_RULES)
            self._available = True
            logger.info("YARA engine initialized with built-in rulesets")
        except ImportError:
            logger.debug("yara-python not installed; YARA scanning fallback active")
            self._available = False
        except Exception as e:
            logger.error(f"YARA compilation failed: {e}")
            self._available = False

    @property
    def is_available(self) -> bool:
        return self._available

    def scan_file(self, file_path: str, sha256: str) -> Optional[ThreatDetectionRecord]:
        if not self._available or not self._compiled_rules:
            return None
        try:
            matches = self._compiled_rules.match(file_path, timeout=10)
            if matches:
                matched_rule = matches[0]
                rule_name = matched_rule.rule
                meta = getattr(matched_rule, "meta", {})
                severity = meta.get("severity", "HIGH")
                desc = meta.get("description", f"Matched YARA rule: {rule_name}")

                return ThreatDetectionRecord(
                    threat_name=f"Yara.{rule_name}",
                    file_path=file_path,
                    sha256=sha256,
                    detection_method="YARA",
                    severity=severity,
                    confidence=95,
                    timestamp=datetime.now(timezone.utc).isoformat(),
                    recommended_response="QUARANTINE",
                    details={
                        "rule": rule_name,
                        "description": desc,
                        "tags": list(matched_rule.tags),
                        "strings": [str(s) for s in matched_rule.strings[:5]]
                    }
                )
        except Exception as e:
            logger.debug(f"YARA scan error on {file_path}: {e}")
        return None


yara_scanner = YaraScanner()
