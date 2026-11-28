"""
CyberGuard Windows EDR & Autonomous Defense Engine.
Provides real-time correlation of endpoint telemetry, behavioral threat scoring,
autonomous response execution (Process Termination, Network Defense / IP Blocking,
Canary Ransomware Containment, FIM Baseline Auditing, and Managed Host Isolation).
"""

import uuid
import logging
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional, Tuple
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.core.config import settings
from app.core.security import sign_agent_command
from app.models.entities import (
    Endpoint, EndpointProcess, EndpointAlert, EndpointTimelineEvent,
    QuarantinedFile, NetworkConnectionRecord, EDRDetection,
    EDRSecurityPolicy, FIMBaselineRecord, AgentCommand, SeverityLevel,
    Incident, IncidentStatus, IncidentTimeline, utc_now
)

logger = logging.getLogger("cyberguard.edr_engine")

SUSPICIOUS_SPAWN_PAIRS = [
    ("winword.exe", "powershell.exe"),
    ("winword.exe", "cmd.exe"),
    ("excel.exe", "powershell.exe"),
    ("excel.exe", "cmd.exe"),
    ("outlook.exe", "powershell.exe"),
    ("w3wp.exe", "cmd.exe"),
    ("w3wp.exe", "powershell.exe"),
    ("sqlservr.exe", "cmd.exe"),
    ("sqlservr.exe", "powershell.exe"),
]

MIMIKATZ_PATTERNS = [
    "sekurlsa", "logonpasswords", "lsadump", "procdump.exe -ma lsass",
    "mimikatz", "dumpert", "nanodump", "comsvcs.dll, minidump"
]

RECOVERY_TAMPERING_PATTERNS = [
    "vssadmin delete shadows",
    "wmic shadowcopy delete",
    "wbadmin delete catalog",
    "bcdedit /set {default} recoveryenabled no",
    "bcdedit /set {default} bootstatuspolicy ignoreallfailures"
]

SCRATCH_DIRS = [
    "\\appdata\\local\\temp\\",
    "\\users\\public\\",
    "\\windows\\temp\\",
]

RANSOMWARE_EXTENSIONS = {
    ".locked", ".crypto", ".lockbit", ".blackcat", ".phobos",
    ".ryuk", ".crypt", ".enc", ".wannacry", ".stop", ".conti",
    ".crypted", ".ragnar", ".hive", ".alphv"
}


async def get_or_create_edr_policy(db: AsyncSession, organization_id: int, endpoint_id: Optional[int] = None) -> EDRSecurityPolicy:
    """Retrieves endpoint-specific or org-wide EDR policy, creating default if not found."""
    if endpoint_id:
        stmt = select(EDRSecurityPolicy).where(
            EDRSecurityPolicy.organization_id == organization_id,
            EDRSecurityPolicy.endpoint_id == endpoint_id
        )
        res = await db.execute(stmt)
        ep_policy = res.scalar_one_or_none()
        if ep_policy:
            return ep_policy

    stmt = select(EDRSecurityPolicy).where(
        EDRSecurityPolicy.organization_id == organization_id,
        EDRSecurityPolicy.endpoint_id == None
    )
    res = await db.execute(stmt)
    org_policy = res.scalar_one_or_none()
    if org_policy:
        return org_policy

    # Create default org policy
    default_policy = EDRSecurityPolicy(
        organization_id=organization_id,
        endpoint_id=None,
        real_time_monitoring=True,
        ransomware_shield=True,
        process_protection=True,
        network_protection=True,
        usb_protection_mode="ALLOW_ALL",
        fim_enabled=True,
        auto_isolation_threshold="HIGH",
        scan_interval_seconds=30
    )
    db.add(default_policy)
    await db.commit()
    await db.refresh(default_policy)
    return default_policy


def create_signed_command(
    endpoint_id: int,
    organization_id: int,
    command_type: str,
    payload: Dict[str, Any],
    issued_by: str = "EDR Autonomous Defense",
    expiry_minutes: int = 15
) -> AgentCommand:
    """Generates an HMAC-SHA256 cryptographically signed command envelope."""
    now = utc_now()
    expires = now + timedelta(minutes=expiry_minutes)
    command_id = str(uuid.uuid4())
    nonce = str(uuid.uuid4())

    now_iso = now.isoformat()
    expires_iso = expires.isoformat()

    signature = sign_agent_command(
        signing_key=settings.SECRET_KEY,
        command_id=command_id,
        endpoint_id=endpoint_id,
        command_type=command_type,
        payload=payload,
        nonce=nonce,
        issued_at=now_iso,
        expires_at=expires_iso,
    )

    return AgentCommand(
        endpoint_id=endpoint_id,
        organization_id=organization_id,
        command_id=command_id,
        command_type=command_type,
        payload=payload,
        nonce=nonce,
        issued_at=now,
        expires_at=expires,
        signature=signature,
        status="PENDING",
        issued_by=issued_by
    )


async def evaluate_edr_telemetry(
    db: AsyncSession,
    endpoint: Endpoint,
    processes: List[Dict[str, Any]],
    network_connections: List[Dict[str, Any]],
    raw_detections: List[Dict[str, Any]],
    fim_records: List[Dict[str, Any]]
) -> List[EDRDetection]:
    """
    Evaluates ingested telemetry against behavioral threat heuristics.
    Executes autonomous containment actions according to configured security policies.
    """
    policy = await get_or_create_edr_policy(db, endpoint.organization_id, endpoint.id)
    generated_detections: List[EDRDetection] = []
    actions_to_execute: List[Tuple[str, Dict[str, Any], str]] = []

    # 1. Process Behavior & Signature Rules
    if policy.process_protection:
        for p in processes:
            p_name = (p.get("name") or "").lower()
            parent = (p.get("parent_name") or "").lower()
            cmdline = (p.get("cmdline") or "").lower()
            path = (p.get("path") or "").lower()
            pid = p.get("pid")
            sha256 = p.get("sha256")
            sig_status = p.get("signature_status", "UNSIGNED")

            # Check suspicious child processes
            for par_expected, child_expected in SUSPICIOUS_SPAWN_PAIRS:
                if par_expected in parent and child_expected in p_name:
                    det = EDRDetection(
                        endpoint_id=endpoint.id,
                        organization_id=endpoint.organization_id,
                        detection_type="SUSPICIOUS_CHILD_PROCESS",
                        severity=SeverityLevel.HIGH,
                        confidence=88,
                        title=f"Suspicious Process Spawn: {p.get('name')} by {p.get('parent_name')}",
                        description=f"Process {p.get('name')} (PID {pid}) was spawned by suspicious parent {p.get('parent_name')}.",
                        evidence={"cmdline": cmdline, "parent": parent, "path": path, "signature": sig_status},
                        process_name=p.get("name"),
                        process_pid=pid,
                        process_path=p.get("path"),
                        process_cmdline=cmdline,
                        process_sha256=sha256,
                        response_action_taken="TERMINATE_PROCESS",
                        status="NEW"
                    )
                    generated_detections.append(det)
                    actions_to_execute.append(("TERMINATE_PROCESS", {"pid": pid, "process_name": p.get("name")}, "Suspicious child process violation"))

            # Check scratch directory execution (unverified binaries in Temp / Public)
            in_scratch = any(s in path for s in SCRATCH_DIRS)
            if in_scratch and sig_status not in ["SIGNED_VERIFIED", "VERIFIED"]:
                det = EDRDetection(
                    endpoint_id=endpoint.id,
                    organization_id=endpoint.organization_id,
                    detection_type="SCRATCH_DIR_EXECUTION",
                    severity=SeverityLevel.MEDIUM,
                    confidence=78,
                    title=f"Unsigned Binary Execution from Temporary Directory",
                    description=f"Process {p.get('name')} running from suspicious scratch path: {path}",
                    evidence={"path": path, "cmdline": cmdline, "signature": sig_status},
                    process_name=p.get("name"),
                    process_pid=pid,
                    process_path=p.get("path"),
                    process_cmdline=cmdline,
                    process_sha256=sha256,
                    response_action_taken="LOGGED",
                    status="NEW"
                )
                generated_detections.append(det)

            # Check credential dumping / Mimikatz commands
            if any(m in cmdline for m in MIMIKATZ_PATTERNS) or "mimikatz" in p_name:
                det = EDRDetection(
                    endpoint_id=endpoint.id,
                    organization_id=endpoint.organization_id,
                    detection_type="CREDENTIAL_THEFT_ATTEMPT",
                    severity=SeverityLevel.CRITICAL,
                    confidence=95,
                    title=f"Credential Dumping / LSASS Tampering Detected",
                    description=f"Process {p.get('name')} executed known credential extraction commands.",
                    evidence={"cmdline": cmdline, "path": path},
                    process_name=p.get("name"),
                    process_pid=pid,
                    process_path=p.get("path"),
                    process_cmdline=cmdline,
                    process_sha256=sha256,
                    response_action_taken="TERMINATE_PROCESS",
                    status="NEW"
                )
                generated_detections.append(det)
                actions_to_execute.append(("TERMINATE_PROCESS", {"pid": pid, "process_name": p.get("name")}, "Credential theft defense"))

            # Check Shadow Copy / Recovery sabotage
            if any(r in cmdline for r in RECOVERY_TAMPERING_PATTERNS) or (p_name in ["vssadmin.exe", "wbadmin.exe"] and "delete" in cmdline):
                det = EDRDetection(
                    endpoint_id=endpoint.id,
                    organization_id=endpoint.organization_id,
                    detection_type="RECOVERY_TAMPERING",
                    severity=SeverityLevel.CRITICAL,
                    confidence=96,
                    title=f"Ransomware Precursor: Volume Shadow Copy Tampering",
                    description=f"Process {p.get('name')} attempted to delete volume shadow copies or disable recovery.",
                    evidence={"cmdline": cmdline, "tool": p_name},
                    process_name=p.get("name"),
                    process_pid=pid,
                    process_path=p.get("path"),
                    process_cmdline=cmdline,
                    process_sha256=sha256,
                    response_action_taken="TERMINATE_PROCESS",
                    status="NEW"
                )
                generated_detections.append(det)
                actions_to_execute.append(("TERMINATE_PROCESS", {"pid": pid, "process_name": p.get("name")}, "Ransomware recovery sabotage defense"))

    # 2. Ransomware Shield & Honeypot Canary Evaluation
    if policy.ransomware_shield:
        for det_raw in raw_detections:
            anom = det_raw.get("anomaly_type")
            if anom in ["CANARY_CORRUPTION_DETECTED", "MASS_ENCRYPTION_BURST"]:
                det = EDRDetection(
                    endpoint_id=endpoint.id,
                    organization_id=endpoint.organization_id,
                    detection_type="RANSOMWARE_ENCRYPTION_DETECTED",
                    severity=SeverityLevel.CRITICAL,
                    confidence=98,
                    title=f"Active Ransomware Encryption Burst Detected",
                    description=det_raw.get("evidence", "Canary honeypot file breached or mass encryption pattern detected."),
                    evidence=det_raw,
                    process_name=det_raw.get("process_name"),
                    process_pid=det_raw.get("process_pid"),
                    process_path=det_raw.get("process_path"),
                    process_sha256=det_raw.get("process_sha256"),
                    response_action_taken="ISOLATE_AND_TERMINATE",
                    status="NEW"
                )
                generated_detections.append(det)
                if det_raw.get("process_pid"):
                    actions_to_execute.append(("TERMINATE_PROCESS", {"pid": det_raw.get("process_pid"), "process_name": det_raw.get("process_name")}, "Ransomware autonomous containment"))
                actions_to_execute.append(("ISOLATE", {"reason": "Autonomous containment: Active ransomware burst detected"}, "Ransomware emergency isolation"))

        # Check FIM for mass ransomware extensions
        ransom_ext_count = 0
        ransom_files = []
        for f in fim_records:
            fpath = (f.get("file_path") or "").lower()
            if any(fpath.endswith(ext) for ext in RANSOMWARE_EXTENSIONS):
                ransom_ext_count += 1
                ransom_files.append(f.get("file_path"))

        if ransom_ext_count >= 3:
            det = EDRDetection(
                endpoint_id=endpoint.id,
                organization_id=endpoint.organization_id,
                detection_type="RANSOMWARE_EXTENSIONS_DETECTED",
                severity=SeverityLevel.CRITICAL,
                confidence=95,
                title=f"Multiple Files Altered With Ransomware Extensions ({ransom_ext_count} files)",
                description=f"Mass modification of files to known ransomware extensions on {endpoint.hostname}.",
                evidence={"affected_files": ransom_files[:10], "count": ransom_ext_count},
                response_action_taken="ISOLATE",
                status="NEW"
            )
            generated_detections.append(det)
            actions_to_execute.append(("ISOLATE", {"reason": f"Autonomous containment: {ransom_ext_count} ransomware files found"}, "Ransomware mass encryption"))

    # 3. Network Defense & Suspicious Connections
    if policy.network_protection:
        for conn in network_connections:
            remote_ip = conn.get("remote_ip")
            reputation = conn.get("reputation", "UNKNOWN")
            is_blocked = conn.get("is_blocked", False)

            if reputation == "MALICIOUS" and not is_blocked:
                det = EDRDetection(
                    endpoint_id=endpoint.id,
                    organization_id=endpoint.organization_id,
                    detection_type="C2_COMMUNICATION_ATTEMPT",
                    severity=SeverityLevel.HIGH,
                    confidence=90,
                    title=f"Outbound C2 Communication Attempt to {remote_ip}",
                    description=f"Process {conn.get('process_name')} attempted outbound connection to malicious IP {remote_ip}.",
                    evidence=conn,
                    process_name=conn.get("process_name"),
                    process_pid=conn.get("process_pid"),
                    response_action_taken="BLOCK_IP",
                    status="NEW"
                )
                generated_detections.append(det)
                actions_to_execute.append(("BLOCK_IP", {"remote_ip": remote_ip, "direction": "outbound"}, "Malicious IP connection block"))

    # Persist Detections & Issue Commands
    for det in generated_detections:
        db.add(det)
        
        # Add to Timeline
        tl = EndpointTimelineEvent(
            endpoint_id=endpoint.id,
            organization_id=endpoint.organization_id,
            event_category="EDR_DETECTION",
            title=det.title,
            process_name=det.process_name,
            process_pid=det.process_pid,
            evidence=det.evidence,
            confidence=det.confidence,
            severity=det.severity,
            action_taken=det.response_action_taken
        )
        db.add(tl)

        # Add to EndpointAlerts
        alt = EndpointAlert(
            endpoint_id=endpoint.id,
            organization_id=endpoint.organization_id,
            alert_type=det.detection_type,
            severity=det.severity,
            title=det.title,
            description=det.description,
            evidence=str(det.evidence),
            mitre_tactic="Execution" if "PROCESS" in det.detection_type else "Impact",
            status="New"
        )
        db.add(alt)

        # Create high/critical incidents if needed
        if det.severity in [SeverityLevel.CRITICAL, SeverityLevel.HIGH]:
            inc = Incident(
                organization_id=endpoint.organization_id,
                incident_code=f"EDR-{uuid.uuid4().hex[:6].upper()}",
                title=det.title,
                description=det.description,
                severity=det.severity,
                status=IncidentStatus.OPEN,
                detection_source="EDR Autonomous Engine",
                affected_assets=[endpoint.hostname],
                evidence=str(det.evidence),
                assigned_to="Autonomous Defense",
                confidence_score=det.confidence,
                recommended_response=det.response_action_taken
            )
            db.add(inc)

    # Execute Autonomous Commands
    for cmd_type, payload, reason in actions_to_execute:
        # Check policy thresholds
        if cmd_type == "ISOLATE":
            if policy.auto_isolation_threshold == "MANUAL_ONLY":
                logger.info(f"Isolation recommended for {endpoint.hostname} but skipped due to MANUAL_ONLY policy.")
                continue
            endpoint.isolation_status = True
        
        if cmd_type == "BLOCK_IP":
            blocked = endpoint.blocked_ips or []
            if payload.get("remote_ip") not in blocked:
                blocked.append(payload.get("remote_ip"))
                endpoint.blocked_ips = blocked

        cmd = create_signed_command(
            endpoint_id=endpoint.id,
            organization_id=endpoint.organization_id,
            command_type=cmd_type,
            payload=payload,
            issued_by=f"EDR Engine ({reason})"
        )
        db.add(cmd)
        logger.info(f"Queued signed {cmd_type} command for endpoint {endpoint.hostname} (ID {endpoint.id})")

    await db.commit()
    return generated_detections
