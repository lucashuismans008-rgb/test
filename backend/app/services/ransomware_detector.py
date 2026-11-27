"""
CyberGuard Ransomware Detection & Behavior Analysis Engine.
Analyzes endpoint telemetry for rapid file encryption patterns, mass modifications,
Volume Shadow Copy tampering, canary honeypot breaches, and ransomware file extension anomalies.
Provides transparent forensic evidence, severity, confidence rating, and recommended response.
Never deletes files or kills processes automatically without administrator verification.
"""

from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

RANSOMWARE_EXTENSIONS = {
    ".locked", ".crypto", ".lockbit", ".blackcat", ".phobos",
    ".ryuk", ".crypt", ".enc", ".wannacry", ".stop", ".conti",
    ".crypted", ".ragnar", ".hive", ".alphv"
}

RECOVERY_TAMPERING_PATTERNS = [
    "vssadmin delete shadows",
    "wmic shadowcopy delete",
    "wbadmin delete catalog",
    "bcdedit /set {default} recoveryenabled no",
    "bcdedit /set {default} bootstatuspolicy ignoreallfailures"
]


def evaluate_ransomware_telemetry(
    endpoint_hostname: str,
    raw_detections: Optional[List[Dict[str, Any]]] = None,
    processes: Optional[List[Dict[str, Any]]] = None,
    fim_records: Optional[List[Dict[str, Any]]] = None
) -> Optional[Dict[str, Any]]:
    """
    Evaluates agent telemetry for multi-stage ransomware behavior signatures.
    Returns structured incident evaluation if ransomware patterns are confirmed, or None.
    """
    raw_detections = raw_detections or []
    processes = processes or []
    fim_records = fim_records or []

    evidence_items = []
    affected_files = []
    suspect_processes = []
    confidence_points = 0

    # 1. Evaluate explicit agent behavioral detections
    for det in raw_detections:
        anomaly = det.get("anomaly_type")
        evidence_items.append(det.get("evidence", "Behavioral anomaly detected"))
        if det.get("affected_files"):
            affected_files.extend(det.get("affected_files"))
        if det.get("process_name"):
            suspect_processes.append(f"{det.get('process_name')} (PID: {det.get('process_pid', 'N/A')})")

        if anomaly == "SHADOW_COPY_DELETION":
            confidence_points += 45
        elif anomaly == "BOOT_RECOVERY_TAMPERING":
            confidence_points += 40
        elif anomaly == "CANARY_CORRUPTION_DETECTED":
            confidence_points += 50

    # 2. Correlate running processes for shadow copy/backup sabotage command lines
    for p in processes:
        name_low = (p.get("name") or "").lower()
        flags = (p.get("flags") or "").lower()
        if p.get("anomaly_type") == "SHADOW_COPY_TAMPERING" or name_low in ["vssadmin.exe", "wbadmin.exe"]:
            confidence_points += 30
            suspect_processes.append(f"{p.get('name')} (PID: {p.get('pid')})")
            evidence_items.append(f"Administrative recovery sabotage tool invoked: {p.get('name')}")

    # 3. Correlate File Integrity Monitoring for mass extension alteration
    mass_ext_count = 0
    for f in fim_records:
        path = f.get("file_path", "").lower()
        for ext in RANSOMWARE_EXTENSIONS:
            if path.endswith(ext):
                mass_ext_count += 1
                affected_files.append(f.get("file_path"))
                break

    if mass_ext_count > 0:
        confidence_points += min(45, mass_ext_count * 15)
        evidence_items.append(f"Identified {mass_ext_count} files with known ransomware extensions.")

    if confidence_points < 30:
        return None

    confidence = min(99, max(50, confidence_points))
    severity = "CRITICAL" if confidence >= 80 else "HIGH"

    return {
        "is_ransomware": True,
        "title": f"Ransomware Behavioral Pattern Detected on {endpoint_hostname}",
        "confidence": confidence,
        "severity": severity,
        "evidence": evidence_items,
        "affected_files": list(set(affected_files)),
        "suspect_processes": list(set(suspect_processes)),
        "recommended_action": "ISOLATE_ENDPOINT",
        "advisory": (
            "Recommended containment: Isolate endpoint via Windows Firewall to prevent lateral propagation. "
            "Preserve system memory for forensics. Do not reboot or terminate processes without validation."
        )
    }
