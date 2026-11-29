"""
EDR Advanced Features API - 8 Module Implementation
Covers: Forensic Terminal, YARA, MITRE ATT&CK, Sysmon, Memory Forensics,
        Defender Orchestration, Playbook Builder, Software CVE Audit
"""
from fastapi import APIRouter, Depends, HTTPException, Body
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from sqlalchemy import delete
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone, timedelta
import asyncio
import logging

from app.core.database import get_db
from app.api.deps import get_current_user, require_roles
from app.models.entities import (
    User, UserRole, Endpoint, AgentCommand,
    EDRPlaybookRule, InstalledSoftwareRecord,
    TerminalSessionLog, YaraScanRecord,
    EDRDetection, EndpointTimelineEvent, SeverityLevel
)
from app.services.edr_response_engine import create_signed_command
from app.schemas.all_schemas import (
    EDRPlaybookRuleCreate, EDRPlaybookRuleResponse, EDRPlaybookRuleUpdate,
    InstalledSoftwareResponse, TerminalCommandRequest, TerminalCommandResponse,
    TerminalLogResponse, YaraScanRequest, YaraScanResponse,
    MitreHeatmapResponse, SysmonEventResponse, MemoryFindingResponse,
    DefenderActionRequest,
)

logger = logging.getLogger("CyberGuard.EDRAdvanced")
router = APIRouter()

def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)

# ===========================================================================
# HELPERS
# ===========================================================================

async def _get_endpoint_or_404(endpoint_id: int, org_id: int, db: AsyncSession) -> Endpoint:
    result = await db.execute(
        select(Endpoint).where(Endpoint.id == endpoint_id, Endpoint.organization_id == org_id)
    )
    ep = result.scalars().first()
    if not ep:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    return ep


# ===========================================================================
# 1. FORENSIC TERMINAL
# ===========================================================================

TERMINAL_BLOCKLIST = [
    "format c:", "format c ", "del /s", "rmdir /s /q c:\\",
    "rd /s /q c:\\", "shutdown /r", "shutdown /s",
    "reg delete hklm", "reg delete hkcu\\software",
    "bcdedit /deletevalue", "wbadmin delete", "vssadmin delete shadows",
    "cipher /w:c", "sfc /scannow /offwindir", "diskpart",
    "net user administrator /delete", "takeown /f c:\\windows",
]

def _is_blocked_command(cmd: str) -> bool:
    lower = cmd.lower().strip()
    return any(blocked in lower for blocked in TERMINAL_BLOCKLIST)


@router.post("/{endpoint_id}/terminal/exec", response_model=TerminalCommandResponse)
async def exec_terminal_command(
    endpoint_id: int,
    request: TerminalCommandRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Dispatch a PowerShell command to the endpoint and return result via signed AgentCommand."""
    ep = await _get_endpoint_or_404(endpoint_id, current_user.organization_id, db)

    # Blocklist check
    if _is_blocked_command(request.command):
        log = TerminalSessionLog(
            endpoint_id=endpoint_id,
            organization_id=current_user.organization_id,
            user_email=current_user.email,
            command=request.command,
            output="BLOCKED: This command is on the security blocklist.",
            status="BLOCKED",
        )
        db.add(log)
        await db.commit()
        await db.refresh(log)
        return TerminalCommandResponse(
            log_id=log.id,
            status="BLOCKED",
            output="BLOCKED: This command is on the security blocklist.",
            executed_at=log.executed_at,
        )

    # Dispatch signed command
    cmd_obj = create_signed_command(
        endpoint_id=endpoint_id,
        organization_id=current_user.organization_id,
        command_type="EXEC_COMMAND",
        payload={
            "command": request.command,
            "shell": request.shell,
            "timeout_seconds": request.timeout_seconds,
        },
        issued_by=current_user.email,
    )
    db.add(cmd_obj)

    log = TerminalSessionLog(
        endpoint_id=endpoint_id,
        organization_id=current_user.organization_id,
        user_email=current_user.email,
        command=request.command,
        output="Dispatched — awaiting agent response.",
        status="PENDING",
    )
    db.add(log)
    await db.commit()
    await db.refresh(log)

    return TerminalCommandResponse(
        log_id=log.id,
        status="PENDING",
        output="Command dispatched to endpoint. Check terminal logs for result.",
        executed_at=log.executed_at,
    )


@router.get("/{endpoint_id}/terminal/logs", response_model=List[TerminalLogResponse])
async def get_terminal_logs(
    endpoint_id: int,
    limit: int = 100,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Retrieve audit history of terminal commands dispatched to an endpoint."""
    await _get_endpoint_or_404(endpoint_id, current_user.organization_id, db)
    result = await db.execute(
        select(TerminalSessionLog)
        .where(TerminalSessionLog.endpoint_id == endpoint_id,
               TerminalSessionLog.organization_id == current_user.organization_id)
        .order_by(TerminalSessionLog.executed_at.desc())
        .limit(limit)
    )
    logs = result.scalars().all()
    return [TerminalLogResponse(
        id=l.id,
        endpoint_id=l.endpoint_id,
        user_email=l.user_email,
        command=l.command,
        output=l.output or "",
        status=l.status,
        executed_at=l.executed_at,
    ) for l in logs]


# ===========================================================================
# 2. YARA SCANNING ENGINE
# ===========================================================================

BUILTIN_YARA_RULES = {
    "LockBit_Ransomware": """
rule LockBit_Ransomware {
    meta: description = "Detects LockBit ransomware artifacts"
    strings:
        $s1 = "lockbit" nocase
        $s2 = ".lockbit" nocase
        $s3 = "LockBit_Ransomware_Note" nocase
        $ext = /\\.[A-Z0-9]{6,8}$/ nocase
    condition: 2 of them
}""",
    "Cobalt_Strike_Beacon": """
rule Cobalt_Strike_Beacon {
    meta: description = "Detects Cobalt Strike beacon artifacts"
    strings:
        $b1 = { 4D 5A 90 00 03 00 00 00 }
        $s1 = "ReflectiveLoader" nocase
        $s2 = "beacon.x64" nocase
        $s3 = "sleep_mask" nocase
        $s4 = "CS_Beacon" nocase
    condition: ($b1 and 1 of ($s*)) or 2 of ($s*)
}""",
    "Mimikatz": """
rule Mimikatz_Tool {
    meta: description = "Detects Mimikatz credential dumper"
    strings:
        $s1 = "mimikatz" nocase
        $s2 = "sekurlsa::logonpasswords" nocase
        $s3 = "lsadump::sam" nocase
        $s4 = "privilege::debug" nocase
        $s5 = "Benjamin Delpy" nocase
    condition: 2 of them
}""",
    "Webshell_Generic": """
rule Webshell_Generic {
    meta: description = "Detects common webshell patterns"
    strings:
        $s1 = "eval(base64_decode" nocase
        $s2 = "shell_exec($_" nocase
        $s3 = "passthru($_" nocase
        $s4 = "system($_REQUEST" nocase
        $s5 = "cmd.exe /c" nocase
    condition: 1 of them
}""",
    "PowerShell_Obfuscated": """
rule PowerShell_Obfuscated {
    meta: description = "Detects obfuscated PowerShell execution"
    strings:
        $s1 = "-EncodedCommand" nocase
        $s2 = "IEX(" nocase
        $s3 = "Invoke-Expression" nocase
        $s4 = "FromBase64String" nocase
        $s5 = "[System.Convert]::FromBase64" nocase
    condition: 2 of them
}""",
}


@router.get("/{endpoint_id}/yara-scans", response_model=List[YaraScanResponse])
async def get_yara_scans(
    endpoint_id: int,
    limit: int = 50,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Get YARA scan history for an endpoint."""
    await _get_endpoint_or_404(endpoint_id, current_user.organization_id, db)
    result = await db.execute(
        select(YaraScanRecord)
        .where(YaraScanRecord.endpoint_id == endpoint_id,
               YaraScanRecord.organization_id == current_user.organization_id)
        .order_by(YaraScanRecord.scanned_at.desc())
        .limit(limit)
    )
    scans = result.scalars().all()
    return [YaraScanResponse(
        id=s.id,
        endpoint_id=s.endpoint_id,
        target_path=s.target_path,
        rule_name=s.rule_name,
        matches_count=s.matches_count,
        findings=s.findings or [],
        status=s.status,
        scanned_at=s.scanned_at,
    ) for s in scans]


@router.post("/{endpoint_id}/yara-scans/run", response_model=YaraScanResponse)
async def run_yara_scan(
    endpoint_id: int,
    request: YaraScanRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Dispatch a YARA scan command to the endpoint."""
    await _get_endpoint_or_404(endpoint_id, current_user.organization_id, db)

    rule_content = request.rule_content
    if not rule_content:
        rule_content = BUILTIN_YARA_RULES.get(request.rule_name, "")

    cmd_obj = create_signed_command(
        endpoint_id=endpoint_id,
        organization_id=current_user.organization_id,
        command_type="YARA_SCAN",
        payload={
            "target_path": request.target_path,
            "rule_name": request.rule_name,
            "rule_content": rule_content,
        },
        issued_by=current_user.email,
    )
    db.add(cmd_obj)

    record = YaraScanRecord(
        endpoint_id=endpoint_id,
        organization_id=current_user.organization_id,
        target_path=request.target_path,
        rule_name=request.rule_name,
        matches_count=0,
        findings=[],
        status="PENDING",
    )
    db.add(record)
    await db.commit()
    await db.refresh(record)

    return YaraScanResponse(
        id=record.id,
        endpoint_id=record.endpoint_id,
        target_path=record.target_path,
        rule_name=record.rule_name,
        matches_count=0,
        findings=[],
        status="PENDING",
        scanned_at=record.scanned_at,
    )


@router.get("/yara-rules/builtin")
async def get_builtin_yara_rules(current_user: User = Depends(get_current_user)):
    """Return list of built-in YARA rule names and descriptions."""
    return [{"name": k, "description": v.strip().split("\n")[1].strip().lstrip("meta: description = \"")} 
            for k, v in BUILTIN_YARA_RULES.items()]


# ===========================================================================
# 3. MITRE ATT&CK HEATMAP
# ===========================================================================

MITRE_DETECTION_MAP: Dict[str, Dict[str, Any]] = {
    "RANSOMWARE_BURST":          {"tactic": "Impact", "tactic_id": "TA0040", "technique": "Data Encrypted for Impact", "technique_id": "T1486"},
    "MASS_FILE_RENAME":          {"tactic": "Impact", "tactic_id": "TA0040", "technique": "Data Encrypted for Impact", "technique_id": "T1486"},
    "SHADOW_COPY_DELETION":      {"tactic": "Impact", "tactic_id": "TA0040", "technique": "Inhibit System Recovery", "technique_id": "T1490"},
    "CANARY_MODIFIED":           {"tactic": "Impact", "tactic_id": "TA0040", "technique": "Data Encrypted for Impact", "technique_id": "T1486"},
    "UNVERIFIED_TEMP_EXEC":      {"tactic": "Execution", "tactic_id": "TA0002", "technique": "User Execution", "technique_id": "T1204"},
    "TEMP_EXEC":                 {"tactic": "Execution", "tactic_id": "TA0002", "technique": "User Execution", "technique_id": "T1204"},
    "HOLLOWING_SUSPECTED":       {"tactic": "Defense Evasion", "tactic_id": "TA0005", "technique": "Process Injection", "technique_id": "T1055"},
    "PROCESS_INJECTION":         {"tactic": "Defense Evasion", "tactic_id": "TA0005", "technique": "Process Injection", "technique_id": "T1055"},
    "MALICIOUS_IP_OUTBOUND":     {"tactic": "Command and Control", "tactic_id": "TA0011", "technique": "Application Layer Protocol", "technique_id": "T1071"},
    "LATERAL_MOVEMENT_SMB":      {"tactic": "Lateral Movement", "tactic_id": "TA0008", "technique": "SMB/Windows Admin Shares", "technique_id": "T1021.002"},
    "MIMIKATZ_DETECTED":         {"tactic": "Credential Access", "tactic_id": "TA0006", "technique": "OS Credential Dumping", "technique_id": "T1003"},
    "LSASS_DUMP":                {"tactic": "Credential Access", "tactic_id": "TA0006", "technique": "OS Credential Dumping", "technique_id": "T1003"},
    "UNAUTHORIZED_USB":          {"tactic": "Initial Access", "tactic_id": "TA0001", "technique": "Replication Through Removable Media", "technique_id": "T1091"},
    "FIM_TAMPERING":             {"tactic": "Persistence", "tactic_id": "TA0003", "technique": "Modify Registry", "technique_id": "T1112"},
    "STARTUP_ENTRY_ADDED":       {"tactic": "Persistence", "tactic_id": "TA0003", "technique": "Registry Run Keys", "technique_id": "T1547.001"},
    "POWERSHELL_OBFUSCATED":     {"tactic": "Execution", "tactic_id": "TA0002", "technique": "PowerShell", "technique_id": "T1059.001"},
    "SCHEDULED_TASK_CREATED":    {"tactic": "Persistence", "tactic_id": "TA0003", "technique": "Scheduled Task/Job", "technique_id": "T1053"},
    "SERVICE_INSTALL":           {"tactic": "Persistence", "tactic_id": "TA0003", "technique": "Create or Modify System Process", "technique_id": "T1543"},
    "HIGH_ENTROPY_PROCESS":      {"tactic": "Defense Evasion", "tactic_id": "TA0005", "technique": "Obfuscated Files or Information", "technique_id": "T1027"},
    "DNS_TUNNELING":             {"tactic": "Command and Control", "tactic_id": "TA0011", "technique": "Application Layer Protocol: DNS", "technique_id": "T1071.004"},
}

MITRE_TACTICS_ORDER = [
    ("TA0001", "Initial Access"),
    ("TA0002", "Execution"),
    ("TA0003", "Persistence"),
    ("TA0004", "Privilege Escalation"),
    ("TA0005", "Defense Evasion"),
    ("TA0006", "Credential Access"),
    ("TA0007", "Discovery"),
    ("TA0008", "Lateral Movement"),
    ("TA0009", "Collection"),
    ("TA0010", "Exfiltration"),
    ("TA0011", "Command and Control"),
    ("TA0040", "Impact"),
]


@router.get("/mitre-heatmap", response_model=MitreHeatmapResponse)
async def get_mitre_heatmap(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Return org-wide MITRE ATT&CK heatmap aggregated from EDR detections."""
    since = utc_now() - timedelta(days=30)
    result = await db.execute(
        select(EDRDetection)
        .where(
            EDRDetection.organization_id == current_user.organization_id,
            EDRDetection.detected_at >= since,
        )
    )
    detections = result.scalars().all()

    # Aggregate technique hit counts
    technique_counts: Dict[str, int] = {}
    technique_meta: Dict[str, Dict[str, str]] = {}
    for det in detections:
        det_type = det.detection_type or ""
        mapping = MITRE_DETECTION_MAP.get(det_type)
        if mapping:
            tid = mapping["technique_id"]
            technique_counts[tid] = technique_counts.get(tid, 0) + 1
            technique_meta[tid] = mapping

    # Build tactic cells
    tactics = []
    for tactic_id, tactic_name in MITRE_TACTICS_ORDER:
        techniques = []
        for tid, meta in technique_meta.items():
            if meta.get("tactic_id") == tactic_id:
                techniques.append({
                    "technique_id": tid,
                    "technique_name": meta["technique"],
                    "hit_count": technique_counts.get(tid, 0),
                    "severity": "critical" if technique_counts.get(tid, 0) >= 10 else
                               "high" if technique_counts.get(tid, 0) >= 5 else
                               "medium" if technique_counts.get(tid, 0) >= 2 else "low",
                })
        tactics.append({
            "tactic_id": tactic_id,
            "tactic_name": tactic_name,
            "techniques": techniques,
            "total_hits": sum(t["hit_count"] for t in techniques),
        })

    total_hits = sum(technique_counts.values())
    return MitreHeatmapResponse(
        total_detections=len(detections),
        total_hits=total_hits,
        period_days=30,
        tactics=tactics,
        top_techniques=sorted(
            [{"technique_id": tid, **technique_meta[tid], "hit_count": cnt}
             for tid, cnt in technique_counts.items()],
            key=lambda x: x["hit_count"], reverse=True
        )[:10],
    )


# ===========================================================================
# 4. SYSMON / WINDOWS EVENT LOG COLLECTOR
# ===========================================================================

@router.get("/{endpoint_id}/sysmon-events", response_model=List[SysmonEventResponse])
async def get_sysmon_events(
    endpoint_id: int,
    limit: int = 200,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Retrieve parsed Sysmon and Windows Security Event log entries for an endpoint."""
    await _get_endpoint_or_404(endpoint_id, current_user.organization_id, db)
    result = await db.execute(
        select(EndpointTimelineEvent)
        .where(
            EndpointTimelineEvent.endpoint_id == endpoint_id,
            EndpointTimelineEvent.organization_id == current_user.organization_id,
        )
        .order_by(EndpointTimelineEvent.timestamp.desc())
        .limit(limit)
    )
    events = result.scalars().all()
    resp_items = []
    for ev in events:
        evidence = ev.evidence if isinstance(ev.evidence, dict) else {}
        event_id = evidence.get("event_id", 1)
        event_type = getattr(ev, "event_category", None) or getattr(ev, "event_type", "SECURITY_EVENT")
        description = getattr(ev, "title", None) or getattr(ev, "description", "Sysmon Event")
        proc_name = getattr(ev, "process_name", None) or evidence.get("process_name", "")
        proc_path = evidence.get("process_path", "")
        tactic = getattr(ev, "mitre_tactic", None) or evidence.get("mitre_tactic", "")
        technique = getattr(ev, "mitre_technique", None) or evidence.get("mitre_technique", "")
        
        # Safe severity extraction (enum or string)
        sev_val = "medium"
        if ev.severity:
            sev_val = ev.severity.value if hasattr(ev.severity, "value") else str(ev.severity).lower()

        ts = ev.timestamp or datetime.utcnow()
        if hasattr(ts, "tzinfo") and ts.tzinfo is not None:
            ts = ts.replace(tzinfo=None)

        resp_items.append(SysmonEventResponse(
            id=ev.id,
            endpoint_id=ev.endpoint_id,
            event_id=int(event_id) if str(event_id).isdigit() else 1,
            event_type=str(event_type),
            description=str(description),
            process_name=str(proc_name or ""),
            process_path=str(proc_path or ""),
            mitre_tactic=str(tactic or ""),
            mitre_technique=str(technique or ""),
            severity=sev_val,
            timestamp=ts,
            event_data=evidence,
        ))
    return resp_items


# ===========================================================================
# 5. MEMORY FORENSICS & PROCESS INJECTION DETECTOR
# ===========================================================================

@router.get("/{endpoint_id}/memory-findings", response_model=List[MemoryFindingResponse])
async def get_memory_findings(
    endpoint_id: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Get memory forensics findings (RWX injections, hollowing suspects) for endpoint."""
    await _get_endpoint_or_404(endpoint_id, current_user.organization_id, db)
    result = await db.execute(
        select(EDRDetection)
        .where(
            EDRDetection.endpoint_id == endpoint_id,
            EDRDetection.organization_id == current_user.organization_id,
            EDRDetection.detection_type.in_(["PROCESS_INJECTION", "HOLLOWING_SUSPECTED", "MEMORY_RWX"]),
        )
        .order_by(EDRDetection.detected_at.desc())
        .limit(100)
    )
    detections = result.scalars().all()
    return [MemoryFindingResponse(
        id=det.id,
        endpoint_id=det.endpoint_id,
        pid=det.evidence.get("pid") if det.evidence else None,
        process_name=det.process_name or "",
        detection_type=det.detection_type,
        confidence=det.confidence_score,
        severity=det.severity.value if det.severity else "high",
        evidence=det.evidence or {},
        detected_at=det.detected_at,
    ) for det in detections]


@router.post("/{endpoint_id}/memory-scan")
async def trigger_memory_scan(
    endpoint_id: int,
    pid: Optional[int] = None,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Trigger memory forensics scan on endpoint (optional: target specific PID)."""
    await _get_endpoint_or_404(endpoint_id, current_user.organization_id, db)
    cmd = create_signed_command(
        endpoint_id=endpoint_id,
        organization_id=current_user.organization_id,
        command_type="MEMORY_SCAN",
        payload={"pid": pid},
        issued_by=current_user.email,
    )
    db.add(cmd)
    await db.commit()
    return {"message": "Memory scan dispatched", "command_id": cmd.command_id}


# ===========================================================================
# 6. WINDOWS DEFENDER CLOUD ORCHESTRATOR
# ===========================================================================

DEFENDER_ACTIONS = ["QUICK_SCAN", "FULL_SCAN", "UPDATE_DEFINITIONS", "GET_STATUS"]


@router.post("/{endpoint_id}/defender/action")
async def defender_action(
    endpoint_id: int,
    request: DefenderActionRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Dispatch a Defender action command to the endpoint (scan, update, status)."""
    if request.action not in DEFENDER_ACTIONS:
        raise HTTPException(status_code=400, detail=f"Invalid action. Allowed: {DEFENDER_ACTIONS}")
    await _get_endpoint_or_404(endpoint_id, current_user.organization_id, db)

    cmd_type = f"DEFENDER_{request.action}"
    cmd = create_signed_command(
        endpoint_id=endpoint_id,
        organization_id=current_user.organization_id,
        command_type=cmd_type,
        payload={"action": request.action},
        issued_by=current_user.email,
    )
    db.add(cmd)
    await db.commit()
    return {
        "message": f"Defender {request.action} command dispatched to endpoint {endpoint_id}",
        "command_id": cmd.command_id,
        "command_type": cmd_type,
    }


@router.get("/{endpoint_id}/defender/status")
async def get_defender_status(
    endpoint_id: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Get cached Windows Defender status from last heartbeat."""
    ep = await _get_endpoint_or_404(endpoint_id, current_user.organization_id, db)
    return {
        "endpoint_id": endpoint_id,
        "defender_status": ep.defender_status,
        "defender_health": ep.defender_health or {},
        "last_seen": ep.last_seen,
    }


# ===========================================================================
# 7. AUTOMATED RESPONSE PLAYBOOK BUILDER
# ===========================================================================

@router.get("/playbooks", response_model=List[EDRPlaybookRuleResponse])
async def list_playbooks(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """List all playbook rules for the organization."""
    result = await db.execute(
        select(EDRPlaybookRule)
        .where(EDRPlaybookRule.organization_id == current_user.organization_id)
        .order_by(EDRPlaybookRule.created_at.desc())
    )
    rules = result.scalars().all()
    return [EDRPlaybookRuleResponse(
        id=r.id,
        organization_id=r.organization_id,
        name=r.name,
        description=r.description or "",
        trigger_type=r.trigger_type,
        condition_config=r.condition_config or {},
        action_type=r.action_type,
        is_active=r.is_active,
        execution_count=r.execution_count,
        last_triggered_at=r.last_triggered_at,
        created_at=r.created_at,
    ) for r in rules]


@router.post("/playbooks", response_model=EDRPlaybookRuleResponse, status_code=201)
async def create_playbook(
    payload: EDRPlaybookRuleCreate,
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN, UserRole.ANALYST])),
    db: AsyncSession = Depends(get_db),
):
    """Create a new automated response playbook rule."""
    rule = EDRPlaybookRule(
        organization_id=current_user.organization_id,
        name=payload.name,
        description=payload.description,
        trigger_type=payload.trigger_type,
        condition_config=payload.condition_config,
        action_type=payload.action_type,
        is_active=True,
    )
    db.add(rule)
    await db.commit()
    await db.refresh(rule)
    return EDRPlaybookRuleResponse(
        id=rule.id,
        organization_id=rule.organization_id,
        name=rule.name,
        description=rule.description or "",
        trigger_type=rule.trigger_type,
        condition_config=rule.condition_config or {},
        action_type=rule.action_type,
        is_active=rule.is_active,
        execution_count=rule.execution_count,
        last_triggered_at=rule.last_triggered_at,
        created_at=rule.created_at,
    )


@router.put("/playbooks/{rule_id}", response_model=EDRPlaybookRuleResponse)
async def update_playbook(
    rule_id: int,
    payload: EDRPlaybookRuleUpdate,
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN, UserRole.ANALYST])),
    db: AsyncSession = Depends(get_db),
):
    """Update an existing playbook rule."""
    result = await db.execute(
        select(EDRPlaybookRule).where(
            EDRPlaybookRule.id == rule_id,
            EDRPlaybookRule.organization_id == current_user.organization_id,
        )
    )
    rule = result.scalars().first()
    if not rule:
        raise HTTPException(status_code=404, detail="Playbook rule not found")

    if payload.name is not None:
        rule.name = payload.name
    if payload.description is not None:
        rule.description = payload.description
    if payload.trigger_type is not None:
        rule.trigger_type = payload.trigger_type
    if payload.condition_config is not None:
        rule.condition_config = payload.condition_config
    if payload.action_type is not None:
        rule.action_type = payload.action_type
    if payload.is_active is not None:
        rule.is_active = payload.is_active

    await db.commit()
    await db.refresh(rule)
    return EDRPlaybookRuleResponse(
        id=rule.id,
        organization_id=rule.organization_id,
        name=rule.name,
        description=rule.description or "",
        trigger_type=rule.trigger_type,
        condition_config=rule.condition_config or {},
        action_type=rule.action_type,
        is_active=rule.is_active,
        execution_count=rule.execution_count,
        last_triggered_at=rule.last_triggered_at,
        created_at=rule.created_at,
    )


@router.delete("/playbooks/{rule_id}", status_code=204)
async def delete_playbook(
    rule_id: int,
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN])),
    db: AsyncSession = Depends(get_db),
):
    """Delete a playbook rule."""
    result = await db.execute(
        select(EDRPlaybookRule).where(
            EDRPlaybookRule.id == rule_id,
            EDRPlaybookRule.organization_id == current_user.organization_id,
        )
    )
    rule = result.scalars().first()
    if not rule:
        raise HTTPException(status_code=404, detail="Playbook rule not found")
    await db.delete(rule)
    await db.commit()


@router.post("/playbooks/{rule_id}/toggle")
async def toggle_playbook(
    rule_id: int,
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN, UserRole.ANALYST])),
    db: AsyncSession = Depends(get_db),
):
    """Toggle active/inactive state of a playbook rule."""
    result = await db.execute(
        select(EDRPlaybookRule).where(
            EDRPlaybookRule.id == rule_id,
            EDRPlaybookRule.organization_id == current_user.organization_id,
        )
    )
    rule = result.scalars().first()
    if not rule:
        raise HTTPException(status_code=404, detail="Playbook rule not found")
    rule.is_active = not rule.is_active
    await db.commit()
    return {"id": rule_id, "is_active": rule.is_active}


# ===========================================================================
# 8. SOFTWARE CVE AUDIT
# ===========================================================================

@router.get("/{endpoint_id}/installed-software", response_model=List[InstalledSoftwareResponse])
async def get_installed_software(
    endpoint_id: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Get software inventory with CVE audit results for an endpoint."""
    await _get_endpoint_or_404(endpoint_id, current_user.organization_id, db)
    result = await db.execute(
        select(InstalledSoftwareRecord)
        .where(
            InstalledSoftwareRecord.endpoint_id == endpoint_id,
            InstalledSoftwareRecord.organization_id == current_user.organization_id,
        )
        .order_by(InstalledSoftwareRecord.cve_count.desc())
    )
    records = result.scalars().all()
    return [InstalledSoftwareResponse(
        id=r.id,
        endpoint_id=r.endpoint_id,
        display_name=r.display_name,
        version=r.version or "",
        publisher=r.publisher or "",
        install_location=r.install_location or "",
        cve_count=r.cve_count,
        cve_matches=r.cve_matches or [],
        risk_level=r.risk_level.value if r.risk_level else "low",
        last_audited=r.last_audited,
    ) for r in records]


@router.post("/{endpoint_id}/software-audit")
async def trigger_software_audit(
    endpoint_id: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Dispatch software inventory collection command to endpoint."""
    await _get_endpoint_or_404(endpoint_id, current_user.organization_id, db)
    cmd = create_signed_command(
        endpoint_id=endpoint_id,
        organization_id=current_user.organization_id,
        command_type="SOFTWARE_AUDIT",
        payload={},
        issued_by=current_user.email,
    )
    db.add(cmd)
    await db.commit()
    return {
        "message": "Software audit dispatched to endpoint",
        "command_id": cmd.command_id,
    }
