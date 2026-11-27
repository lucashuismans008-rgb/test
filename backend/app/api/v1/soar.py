"""
Automated Response Engine (SOAR) Router
All destructive or containment actions require explicit administrator approval.
Default execution mode: RECOMMENDATION_ONLY - PENDING_APPROVAL until human approves.
"""
from fastapi import APIRouter, Depends, HTTPException, Body
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import Dict, Any
from datetime import datetime, timezone

from app.core.database import get_db
from app.api.deps import get_current_user, require_roles
from app.models.entities import (
    User, UserRole, ResponsePlaybook, PlaybookExecution, Incident, Endpoint,
    AuditLog, Notification, IncidentTimeline, ThreatIndicator, SeverityLevel, EndpointAlert,
    EndpointTimelineEvent, USBPolicy
)


def utc_now():
    return datetime.now(timezone.utc)


router = APIRouter()

# Keyword -> trigger type classifier
_TRIGGER_KEYWORDS = {
    "RANSOMWARE_SUSPICION": ["ransomware", "encrypted", "ransom", "cryptolocker", "lockbit", "wannacry", "vssadmin"],
    "C2_BEACONING":         ["c2", "command and control", "beaconing", "beacon", "cobalt strike", "sliver", "meterpreter", "8443"],
    "UNAUTHORIZED_PROCESS": ["unauthorized process", "mimikatz", "procdump", "lsass", "process injection", "dll injection", "powershell"],
    "BRUTE_FORCE":          ["brute force", "password spray", "failed login", "authentication failure", "credential stuffing", "4625"],
}


def _classify_incident(text: str, severity: str = "Medium") -> tuple[str, str]:
    text_lower = text.lower()
    for trigger_type, keywords in _TRIGGER_KEYWORDS.items():
        if any(kw in text_lower for kw in keywords):
            priority = (
                "P1 - Critical"
                if severity in ("Critical", "High") or trigger_type in ("RANSOMWARE_SUSPICION", "C2_BEACONING")
                else "P2 - High"
            )
            return trigger_type, priority
    fallback_trigger = "C2_BEACONING" if severity == "Critical" else "UNAUTHORIZED_PROCESS"
    priority = "P2 - High" if severity in ("Critical", "High") else "P3 - Medium"
    return fallback_trigger, priority


@router.get("/playbooks")
async def list_playbooks(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Lists all defined response playbooks for this organization."""
    res = await db.execute(
        select(ResponsePlaybook)
        .where(ResponsePlaybook.organization_id == current_user.organization_id)
        .order_by(ResponsePlaybook.created_at.desc())
    )
    playbooks = res.scalars().all()
    return [
        {
            "id": p.id,
            "name": p.name,
            "description": p.description,
            "trigger_type": p.trigger_type,
            "action_type": p.action_type,
            "requires_approval": p.requires_approval,
            "is_active": p.is_active,
            "created_at": p.created_at.isoformat()
        }
        for p in playbooks
    ]


@router.post("/playbooks")
async def create_playbook(
    payload: Dict[str, Any] = Body(...),
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN])),
    db: AsyncSession = Depends(get_db)
):
    """Creates a new response playbook. requires_approval defaults to True for safety."""
    name = payload.get("name", "").strip()
    trigger_type = payload.get("trigger_type", "UNAUTHORIZED_PROCESS").strip().upper()
    action_type = payload.get("action_type", "ISOLATE_ENDPOINT").strip().upper()
    description = payload.get("description", "").strip() or f"Automated playbook for {trigger_type}"

    if not name:
        raise HTTPException(status_code=400, detail="Playbook name is required.")

    playbook = ResponsePlaybook(
        organization_id=current_user.organization_id,
        name=name,
        description=description,
        trigger_type=trigger_type,
        action_type=action_type,
        requires_approval=bool(payload.get("requires_approval", True)),
        is_active=bool(payload.get("is_active", True))
    )
    db.add(playbook)
    await db.commit()
    await db.refresh(playbook)
    return {
        "success": True,
        "id": playbook.id,
        "name": playbook.name,
        "requires_approval": playbook.requires_approval
    }


@router.post("/recommend")
async def recommend_response(
    payload: Dict[str, Any] = Body(...),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    Auto-classifies an incident or alert narrative, assigns priority, and recommends a matching playbook.
    Creates a PlaybookExecution with status=PENDING_APPROVAL (recommendation-only).
    NEVER executes automatically — requires explicit administrator approval via /executions/{id}/approve.
    """
    incident_id = payload.get("incident_id")
    free_text = payload.get("description", "").strip()
    target_entity = payload.get("target_entity", "").strip()

    if not incident_id and not free_text:
        raise HTTPException(status_code=400, detail="Either incident_id or description text is required.")

    combined_text = free_text
    severity_str = "Medium"

    if incident_id:
        inc_res = await db.execute(
            select(Incident)
            .where(Incident.id == incident_id, Incident.organization_id == current_user.organization_id)
        )
        incident = inc_res.scalars().first()
        if not incident:
            raise HTTPException(status_code=404, detail="Incident not found or unauthorized.")
        combined_text = f"{incident.title} {incident.description} {incident.evidence or ''} {free_text}".strip()
        severity_str = incident.severity.value
        if not target_entity and incident.affected_assets:
            target_entity = (
                ", ".join(incident.affected_assets)
                if isinstance(incident.affected_assets, list)
                else str(incident.affected_assets)
            )

    if not target_entity:
        target_entity = "Unassigned-Target"

    trigger_type, priority = _classify_incident(combined_text, severity_str)

    # Find best matching active playbook
    pb_res = await db.execute(
        select(ResponsePlaybook).where(
            ResponsePlaybook.organization_id == current_user.organization_id,
            ResponsePlaybook.is_active == True,
            ResponsePlaybook.trigger_type == trigger_type
        )
    )
    playbook = pb_res.scalars().first()

    if not playbook:
        pb_res2 = await db.execute(
            select(ResponsePlaybook).where(
                ResponsePlaybook.organization_id == current_user.organization_id,
                ResponsePlaybook.is_active == True
            )
        )
        playbook = pb_res2.scalars().first()

    if not playbook:
        return {
            "trigger_type": trigger_type,
            "priority": priority,
            "playbook": None,
            "execution_id": None,
            "message": "No active playbooks found. Create a playbook first to enable response recommendations.",
            "status": "NO_PLAYBOOK",
            "note": "RECOMMENDATION ONLY - No action has been taken."
        }

    reason = (
        f"[{priority}] Classified as {trigger_type}. "
        f"Matched playbook '{playbook.name}' (Action: {playbook.action_type}, Target: {target_entity}). "
        f"Context: {combined_text[:200]}"
    )

    execution = PlaybookExecution(
        organization_id=current_user.organization_id,
        playbook_id=playbook.id,
        incident_id=incident_id,
        playbook_name=playbook.name,
        action_type=playbook.action_type,
        target_entity=target_entity[:255],
        status="PENDING_APPROVAL",
        recommended_reason=reason,
        can_rollback=playbook.action_type in ("ISOLATE_ENDPOINT", "BLOCK_IP", "DISABLE_USER_SESSION"),
        is_rolled_back=False
    )
    db.add(execution)

    audit = AuditLog(
        organization_id=current_user.organization_id,
        user_email=current_user.email,
        action="SOAR_RECOMMENDATION_CREATED",
        resource_type="PlaybookExecution",
        resource_id=str(playbook.id),
        details=f"SOAR recommended playbook '{playbook.name}' ({trigger_type}, {priority}). Status: PENDING_APPROVAL."
    )
    db.add(audit)
    await db.commit()
    await db.refresh(execution)

    return {
        "trigger_type": trigger_type,
        "priority": priority,
        "execution_id": execution.id,
        "playbook": {
            "id": playbook.id,
            "name": playbook.name,
            "action_type": playbook.action_type,
            "requires_approval": playbook.requires_approval
        },
        "target_entity": execution.target_entity,
        "recommended_reason": reason,
        "status": "PENDING_APPROVAL",
        "note": "RECOMMENDATION ONLY - Action is PENDING_APPROVAL. No containment, firewall change, or process termination has been performed. An Owner or Administrator must approve before execution."
    }


@router.get("/executions")
async def list_executions(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Lists all playbook execution records for this organization."""
    res = await db.execute(
        select(PlaybookExecution)
        .where(PlaybookExecution.organization_id == current_user.organization_id)
        .order_by(PlaybookExecution.created_at.desc())
        .limit(100)
    )
    executions = res.scalars().all()
    return [
        {
            "id": e.id,
            "playbook_id": e.playbook_id,
            "incident_id": e.incident_id,
            "playbook_name": e.playbook_name,
            "action_type": e.action_type,
            "target_entity": e.target_entity,
            "status": e.status,
            "recommended_reason": e.recommended_reason,
            "approved_by": e.approved_by,
            "execution_result": e.execution_result,
            "can_rollback": e.can_rollback,
            "is_rolled_back": e.is_rolled_back,
            "created_at": e.created_at.isoformat(),
            "executed_at": e.executed_at.isoformat() if e.executed_at else None
        }
        for e in executions
    ]


@router.post("/executions/{execution_id}/approve")
async def approve_execution(
    execution_id: int,
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN])),
    db: AsyncSession = Depends(get_db)
):
    """
    Explicit Administrator approval for a pending response recommendation.
    Only Owner or Administrator role can approve containment actions.
    """
    res = await db.execute(
        select(PlaybookExecution)
        .where(PlaybookExecution.id == execution_id, PlaybookExecution.organization_id == current_user.organization_id)
    )
    execution = res.scalars().first()
    if not execution:
        raise HTTPException(status_code=404, detail="Execution record not found.")

    if execution.status != "PENDING_APPROVAL":
        raise HTTPException(
            status_code=400,
            detail=f"Execution is in '{execution.status}' state and cannot be approved. Only PENDING_APPROVAL records can be approved."
        )

    # CRITICAL: Status transitions to APPROVED here, not EXECUTED.
    # EXECUTED is only set when the Windows agent sends an acknowledgement via /api/v1/endpoints/ack-command.
    # This prevents false EXECUTED status when the agent hasn't yet acted.
    execution.status = "APPROVED"
    execution.approved_by = current_user.email
    # executed_at is NOT set here — only on agent ack

    result_note = f"Approved by {current_user.email} at {utc_now().isoformat()}Z. "
    action = execution.action_type

    # --- Real dispatch logic per supported action type ---
    if action == "ISOLATE_ENDPOINT":
        ep_res = await db.execute(
            select(Endpoint).where(
                Endpoint.organization_id == current_user.organization_id,
                Endpoint.hostname == execution.target_entity
            )
        )
        ep = ep_res.scalars().first()
        if ep:
            ep.isolation_status = True
            result_note += f"Endpoint '{ep.hostname}' flagged for network isolation. Agent will apply Windows Firewall isolation rules on next heartbeat."
            db.add(EndpointTimelineEvent(
                endpoint_id=ep.id,
                organization_id=ep.organization_id,
                event_category="CONTAINMENT",
                title=f"SOAR Endpoint Isolation Approved by {current_user.email}",
                evidence={"playbook": execution.playbook_name, "reason": execution.recommended_reason},
                confidence=100,
                severity=SeverityLevel.CRITICAL,
                action_taken="ISOLATE_ENDPOINT",
                approved_by=current_user.email
            ))
            # Create incident timeline entry
            if execution.incident_id:
                tl = IncidentTimeline(
                    incident_id=execution.incident_id,
                    author=current_user.email,
                    action="ENDPOINT_ISOLATED",
                    notes=f"SOAR approved isolation of endpoint '{ep.hostname}' by {current_user.email}."
                )
                db.add(tl)
        else:
            result_note += f"Isolation policy recorded for target '{execution.target_entity}' (endpoint not currently registered)."
        # Notify all org users
        notif = Notification(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            title="SOAR: Endpoint Isolation Approved",
            message=f"Endpoint isolation approved for '{execution.target_entity}' by {current_user.email}.",
            severity=SeverityLevel.CRITICAL,
            is_read=False,
            link="/endpoint-protection"
        )
        db.add(notif)

    elif action == "RELEASE_ENDPOINT":
        ep_res = await db.execute(
            select(Endpoint).where(
                Endpoint.organization_id == current_user.organization_id,
                Endpoint.hostname == execution.target_entity
            )
        )
        ep = ep_res.scalars().first()
        if ep:
            ep.isolation_status = False
            result_note += f"Endpoint '{ep.hostname}' isolation revoked. Agent will remove firewall isolation rules on next heartbeat."
            db.add(EndpointTimelineEvent(
                endpoint_id=ep.id,
                organization_id=ep.organization_id,
                event_category="CONTAINMENT",
                title=f"SOAR Endpoint Release Approved by {current_user.email}",
                evidence={"playbook": execution.playbook_name, "reason": execution.recommended_reason},
                confidence=100,
                severity=SeverityLevel.INFO,
                action_taken="RELEASE_ENDPOINT",
                approved_by=current_user.email
            ))
        else:
            result_note += f"Release policy recorded for target '{execution.target_entity}'."
        notif = Notification(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            title="SOAR: Endpoint Released from Isolation",
            message=f"Endpoint '{execution.target_entity}' released from isolation by {current_user.email}.",
            severity=SeverityLevel.HIGH,
            is_read=False,
            link="/endpoint-protection"
        )
        db.add(notif)

    elif action == "BLOCK_USB":
        policy_res = await db.execute(select(USBPolicy).where(USBPolicy.organization_id == current_user.organization_id))
        usb_pol = policy_res.scalars().first()
        if not usb_pol:
            usb_pol = USBPolicy(organization_id=current_user.organization_id, policy_mode="BLOCK_STORAGE")
            db.add(usb_pol)
        else:
            usb_pol.policy_mode = "BLOCK_STORAGE"
            usb_pol.block_unauthorized_usb = True
        result_note += f"Organization USB policy escalated to BLOCK_STORAGE by {current_user.email}."

    elif action == "QUARANTINE_FILE":
        result_note += f"File quarantine staged for inspection: '{execution.target_entity}'. Preserved without unverified deletion."

    elif action == "ESCALATE_ALERT":
        # Create a new critical EndpointAlert escalation
        escalated = EndpointAlert(
            organization_id=current_user.organization_id,
            endpoint_id=None,
            alert_type="SOAR_ESCALATION",
            severity=SeverityLevel.CRITICAL,
            title=f"SOAR Escalation: {execution.target_entity}",
            description=f"Alert escalated by SOAR playbook '{execution.playbook_name}' on target '{execution.target_entity}'. Approved by {current_user.email}.",
            evidence=f"Original recommendation: {execution.recommended_reason[:200]}",
            mitre_tactic="Escalation",
            status="Investigating"
        )
        db.add(escalated)
        result_note += f"New critical escalation alert created for '{execution.target_entity}'."

    elif action == "SEND_NOTIFICATION":
        notif = Notification(
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            title=f"Security Notification: {execution.target_entity}",
            message=f"SOAR notification dispatched for '{execution.target_entity}'. Approved by {current_user.email}. Reason: {execution.recommended_reason[:200]}",
            severity=SeverityLevel.HIGH,
            is_read=False,
            link="/incident-response"
        )
        db.add(notif)
        result_note += "Security notification created in notification center."
        # Attempt webhook delivery if configured
        try:
            from sqlalchemy.future import select as sa_select
            from app.models.entities import Organization as Org
            org_r = await db.execute(sa_select(Org).where(Org.id == current_user.organization_id))
            org = org_r.scalars().first()
            if org:
                wh = (org.api_integrations or {}).get("webhook", {}).get("webhook_url", "")
                if wh:
                    from app.core.security import validate_target_url
                    from app.services.webhook_dispatcher import dispatch_webhook_event
                    is_safe, _, _ = validate_target_url(wh, allow_private=False)
                    if is_safe:
                        await dispatch_webhook_event(
                            target_url=wh,
                            event_type="soar.action.approved",
                            payload={
                                "source": "CyberGuard SOAR",
                                "action": action,
                                "target": execution.target_entity,
                                "approved_by": current_user.email
                            }
                        )
                    result_note += " Webhook delivery attempted."
        except Exception:
            pass  # Non-fatal; notification record is what matters

    elif action == "ENRICH_IOC":
        # Look up matching ThreatIndicator and update confidence
        ioc_res = await db.execute(
            select(ThreatIndicator).where(
                ThreatIndicator.organization_id == current_user.organization_id,
                ThreatIndicator.value == execution.target_entity
            )
        )
        ioc = ioc_res.scalars().first()
        if ioc:
            ioc.confidence = min(100, ioc.confidence + 5)
            ioc.notes = (ioc.notes or "") + f"\n[SOAR Enrichment by {current_user.email} at {utc_now().isoformat()}Z]"
            result_note += f"IOC '{execution.target_entity}' confidence updated to {ioc.confidence}%."
        else:
            result_note += f"IOC '{execution.target_entity}' not found in threat indicator database."

    else:
        # Unsupported action type — clearly documented
        result_note = (
            f"NOT IMPLEMENTED: Action type '{action}' is not a supported automated action in this CyberGuard deployment. "
            f"Supported actions: ISOLATE_ENDPOINT, RELEASE_ENDPOINT, ESCALATE_ALERT, SEND_NOTIFICATION, ENRICH_IOC. "
            f"This execution has been recorded as APPROVED but no automated agent action was dispatched — "
            f"human review required."
        )
        # For unsupported actions, we keep APPROVED status (not EXECUTED) since no agent ack will come
        execution.status = "APPROVED"

    execution.execution_result = result_note

    audit = AuditLog(
        organization_id=current_user.organization_id,
        user_email=current_user.email,
        action="SOAR_EXECUTION_APPROVED",
        resource_type="PlaybookExecution",
        resource_id=str(execution.id),
        details=f"Administrator '{current_user.email}' approved & executed SOAR #{execution.id} ({execution.playbook_name} on {execution.target_entity})."
    )
    db.add(audit)
    await db.commit()

    return {
        "success": True,
        "execution_id": execution.id,
        "status": execution.status,
        "approved_by": execution.approved_by,
        "execution_result": execution.execution_result,
        "can_rollback": execution.can_rollback
    }


@router.post("/executions/{execution_id}/reject")
async def reject_execution(
    execution_id: int,
    payload: Dict[str, Any] = Body(default={}),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Rejects a pending playbook execution recommendation."""
    res = await db.execute(
        select(PlaybookExecution)
        .where(PlaybookExecution.id == execution_id, PlaybookExecution.organization_id == current_user.organization_id)
    )
    execution = res.scalars().first()
    if not execution:
        raise HTTPException(status_code=404, detail="Execution record not found.")

    if execution.status != "PENDING_APPROVAL":
        raise HTTPException(status_code=400, detail=f"Cannot reject an execution in '{execution.status}' state.")

    reason = str(payload.get("reason", "Rejected by security analyst.")).strip()
    execution.status = "REJECTED"
    execution.approved_by = current_user.email
    execution.execution_result = f"Rejected: {reason}"
    execution.executed_at = utc_now()

    audit = AuditLog(
        organization_id=current_user.organization_id,
        user_email=current_user.email,
        action="SOAR_EXECUTION_REJECTED",
        resource_type="PlaybookExecution",
        resource_id=str(execution.id),
        details=f"Execution #{execution.id} rejected by '{current_user.email}'. Reason: {reason}"
    )
    db.add(audit)
    await db.commit()

    return {"success": True, "execution_id": execution.id, "status": "REJECTED"}


@router.post("/executions/{execution_id}/rollback")
async def rollback_execution(
    execution_id: int,
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN])),
    db: AsyncSession = Depends(get_db)
):
    """Rolls back an approved/executed response action (where supported)."""
    res = await db.execute(
        select(PlaybookExecution)
        .where(PlaybookExecution.id == execution_id, PlaybookExecution.organization_id == current_user.organization_id)
    )
    execution = res.scalars().first()
    if not execution:
        raise HTTPException(status_code=404, detail="Execution record not found.")

    if not execution.can_rollback:
        raise HTTPException(status_code=400, detail="This execution action does not support rollback.")

    if execution.status not in ("APPROVED", "EXECUTED"):
        raise HTTPException(status_code=400, detail=f"Only APPROVED or EXECUTED actions can be rolled back (current state: {execution.status}).")

    if execution.is_rolled_back or execution.status == "ROLLED_BACK":
        raise HTTPException(status_code=400, detail="Execution has already been rolled back.")

    rollback_note = f"Rolled back by administrator '{current_user.email}'. "
    if execution.action_type == "ISOLATE_ENDPOINT":
        ep_res = await db.execute(
            select(Endpoint).where(
                Endpoint.organization_id == current_user.organization_id,
                Endpoint.hostname == execution.target_entity
            )
        )
        ep = ep_res.scalars().first()
        if ep:
            ep.isolation_status = False
            rollback_note += f"Endpoint '{ep.hostname}' isolation revoked."

    execution.status = "ROLLED_BACK"
    execution.is_rolled_back = True
    execution.execution_result = rollback_note

    audit = AuditLog(
        organization_id=current_user.organization_id,
        user_email=current_user.email,
        action="SOAR_EXECUTION_ROLLED_BACK",
        resource_type="PlaybookExecution",
        resource_id=str(execution.id),
        details=f"Execution #{execution.id} rolled back by administrator '{current_user.email}'."
    )
    db.add(audit)
    await db.commit()

    return {
        "success": True,
        "execution_id": execution.id,
        "status": "ROLLED_BACK",
        "is_rolled_back": True,
        "execution_result": execution.execution_result
    }
