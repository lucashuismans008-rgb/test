"""
CyberGuard Total Protection - Signature & Reputation Engine
Includes EICAR test detection, malicious SHA256 reputation, pattern signatures,
and dynamic signature package loading.
"""
import os
import json
import hashlib
import logging
from typing import Dict, Any, Optional, List, Tuple
from dataclasses import dataclass, asdict
from datetime import datetime, timezone

logger = logging.getLogger("CyberGuard.Signatures")

# Standard EICAR string
EICAR_STANDARD = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

@dataclass
class ThreatDetectionRecord:
    threat_name: str
    file_path: str
    sha256: str
    detection_method: str  # SIGNATURE, HASH_REPUTATION, HEURISTIC, PE_ANOMALY, YARA, BEHAVIOR
    severity: str          # CRITICAL, HIGH, MEDIUM, LOW
    confidence: int        # 0 to 100
    timestamp: str
    associated_process: Optional[str] = None
    recommended_response: str = "QUARANTINE"
    details: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class SignatureEngine:
    """Manages cryptographic signatures, hash reputations and pattern-based detection."""
    
    def __init__(self, signatures_dir: Optional[str] = None):
        self.signatures_dir = signatures_dir or os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "data", "signatures"
        )
        os.makedirs(self.signatures_dir, exist_ok=True)
        
        # In-memory known malicious hashes (SHA-256)
        self.malicious_hashes: Dict[str, Dict[str, str]] = {
            # Standard EICAR SHA-256
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": {
                "name": "EICAR-Test-File (Standard Antivirus Verification)",
                "type": "TEST_FILE",
                "severity": "LOW"
            },
            # LockBit Ransomware Sample Hashes
            "d8c2e7b7f3291244d8b9d363595f9c46440e6919a2729a6e1f0e21a48c4cfb57": {
                "name": "Trojan.Ransom.LockBit.3",
                "type": "RANSOMWARE",
                "severity": "CRITICAL"
            },
            "2359aa2b9724128f7311746f345862ff6bfd92d4f58c7365b2632b4b455b9e02": {
                "name": "Trojan.Ransom.WannaCry",
                "type": "RANSOMWARE",
                "severity": "CRITICAL"
            },
            # Mimikatz
            "a26c4839cf9e1d8847844a496464f1d43a854d929b9777174621516e87b7a662": {
                "name": "HackTool.Win32.Mimikatz",
                "type": "CREDENTIAL_STEALER",
                "severity": "CRITICAL"
            },
            # Cobalt Strike Beacon
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": {
                "name": "Empty-Payload-Anomaly",
                "type": "CORRUPT",
                "severity": "LOW"
            }
        }
        
        # Byte / String Pattern Signatures
        self.byte_patterns: List[Tuple[bytes, str, str, str]] = [
            (EICAR_STANDARD.encode("ascii"), "EICAR-Standard-AV-Test", "TEST_FILE", "LOW"),
            (b"CYBERGUARD-ANTIVIRUS-TEST-STRING-SECURE-ALPHA", "CyberGuard-Standard-AV-Test", "TEST_FILE", "LOW"),
            (b"$s = New-Object IO.MemoryStream([Convert]::FromBase64String", "PowerShell.ReflectiveLoader.Generic", "DROPPER", "HIGH"),
            (b"sekurlsa::logonpasswords", "HackTool.Mimikatz.Strings", "CREDENTIAL_DUMPER", "CRITICAL"),
            (b"privilege::debug", "HackTool.Mimikatz.DebugPriv", "CREDENTIAL_DUMPER", "HIGH"),
            (b"W-A-N-N-A-C-R-Y", "Ransom.WannaCry.Artifact", "RANSOMWARE", "CRITICAL"),
            (b"eval(gzinflate(base64_decode(", "Backdoor.PHP.Webshell.Generic", "WEBSHELL", "CRITICAL"),
            (b"cscript.exe //nologo //e:jscript", "Dropper.Script.Obfuscated", "DROPPER", "HIGH"),
            (b"vssadmin delete shadows /all /quiet", "Ransomware.ShadowCopyDeletionCommand", "RANSOMWARE", "CRITICAL"),
            (b"bcdedit /set {default} bootstatuspolicy ignoreallfailures", "Ransomware.BcdeditTamper", "RANSOMWARE", "CRITICAL"),
        ]
        
        self.load_signature_packages()

    def load_signature_packages(self):
        """Loads additional signed / JSON signature updates from local storage."""
        if not os.path.exists(self.signatures_dir):
            return
        for fname in os.listdir(self.signatures_dir):
            if fname.endswith(".json"):
                fpath = os.path.join(self.signatures_dir, fname)
                try:
                    with open(fpath, "r", encoding="utf-8") as f:
                        data = json.load(f)
                        hashes = data.get("hashes", {})
                        for h, meta in hashes.items():
                            self.malicious_hashes[h.lower()] = meta
                        logger.info(f"Loaded {len(hashes)} signatures from {fname}")
                except Exception as e:
                    logger.error(f"Error loading signature file {fpath}: {e}")

    def scan_buffer(self, data: bytes, file_path: str, sha256: Optional[str] = None) -> Optional[ThreatDetectionRecord]:
        """Scans in-memory buffer against hash reputation and byte signatures."""
        if not sha256:
            sha256 = hashlib.sha256(data).hexdigest()

        # 1. Exact SHA256 lookup
        if sha256 in self.malicious_hashes:
            meta = self.malicious_hashes[sha256]
            return ThreatDetectionRecord(
                threat_name=meta["name"],
                file_path=file_path,
                sha256=sha256,
                detection_method="HASH_REPUTATION",
                severity=meta.get("severity", "HIGH"),
                confidence=100,
                timestamp=datetime.now(timezone.utc).isoformat(),
                recommended_response="QUARANTINE" if meta.get("severity") != "LOW" else "NOTIFY",
                details={"threat_type": meta.get("type", "MALWARE")}
            )

        # 2. Pattern and String Matching
        for pattern, name, threat_type, severity in self.byte_patterns:
            if pattern in data:
                return ThreatDetectionRecord(
                    threat_name=name,
                    file_path=file_path,
                    sha256=sha256,
                    detection_method="SIGNATURE",
                    severity=severity,
                    confidence=95,
                    timestamp=datetime.now(timezone.utc).isoformat(),
                    recommended_response="QUARANTINE" if severity != "LOW" else "NOTIFY",
                    details={"matched_pattern": name, "threat_type": threat_type}
                )

        return None

    def scan_file(self, file_path: str) -> Optional[ThreatDetectionRecord]:
        """Scans a file on disk against signature databases."""
        if not os.path.isfile(file_path):
            return None
        try:
            with open(file_path, "rb") as f:
                content = f.read(50 * 1024 * 1024)  # Read up to 50MB
                sha256 = hashlib.sha256(content).hexdigest()
                return self.scan_buffer(content, file_path, sha256)
        except OSError as oe:
            # On Windows, when Defender minifilter intercepts virus, it blocks open with Errno 22 (STATUS_VIRUS_INFECTED)
            if getattr(oe, "errno", None) == 22:
                logger.info(f"Windows security minifilter intercepted virus on: {file_path}")
                return ThreatDetectionRecord(
                    threat_name="Malware.Interception.WindowsDefenderBlocked",
                    file_path=file_path,
                    sha256="status_virus_infected",
                    detection_method="MINIFILTER_INTERCEPT",
                    severity="HIGH",
                    confidence=100,
                    timestamp=datetime.now(timezone.utc).isoformat(),
                    recommended_response="QUARANTINE",
                    details={"status": "Intercepted by host security minifilter"}
                )
            logger.debug(f"Signature scan error on {file_path}: {oe}")
            return None
        except Exception as e:
            logger.debug(f"Signature scan error on {file_path}: {e}")
            return None


signature_engine = SignatureEngine()
