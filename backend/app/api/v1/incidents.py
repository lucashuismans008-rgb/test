from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import List, Optional
from datetime import datetime, timezone, timedelta

from app.core.database import get_db
from app.api.deps import get_current_user
from app.models.entities import User, Incident, IncidentStatus, IncidentTimeline, SeverityLevel, AuditLog
from app.schemas.all_schemas import IncidentCreate, IncidentUpdate
from app.services.webhook_dispatcher import trigger_webhook

def utc_now():
    return datetime.now(timezone.utc)

router = APIRouter()

@router.get("/")
async def list_incidents(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    stmt = select(Incident).where(Incident.organization_id == current_user.organization_id)
    if status and status in [s.value for s in IncidentStatus]:
        stmt = stmt.where(Incident.status == IncidentStatus(status))
    if severity and severity in [s.value for s in SeverityLevel]:
        stmt = stmt.where(Incident.severity == SeverityLevel(severity))

    res = await db.execute(stmt.order_by(Incident.created_at.desc()))
    return res.scalars().all()

@router.post("/")
async def create_incident(
    req: IncidentCreate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    # Incident deduplication: check if an identical ongoing incident was created within the last 15 minutes
    recent_cutoff = utc_now() - timedelta(minutes=15)
    existing_res = await db.execute(
        select(Incident).where(
            Incident.organization_id == current_user.organization_id,
            Incident.title == req.title,
            Incident.status.in_([IncidentStatus.OPEN, IncidentStatus.INVESTIGATING, IncidentStatus.DETECTED, IncidentStatus.SUSPECTED]),
            Incident.created_at >= recent_cutoff
        )
    )
    existing_inc = existing_res.scalars().first()
    if existing_inc:
        if req.evidence and req.evidence not in (existing_inc.evidence or ""):
            existing_inc.evidence = f"{existing_inc.evidence}\n[Follow-up Telemetry] {req.evidence}"
        existing_inc.updated_at = utc_now()
        await db.commit()
        await db.refresh(existing_inc)
        return existing_inc

    code = f"INC-{int(utc_now().timestamp()) % 100000:05d}"
    incident = Incident(
        organization_id=current_user.organization_id,
        incident_code=code,
        title=req.title,
        description=req.description,
        severity=req.severity,
        status=IncidentStatus.OPEN,
        detection_source=req.detection_source,
        affected_assets=req.affected_assets,
        assigned_to=req.assigned_to or current_user.full_name,
        evidence=req.evidence
    )
    db.add(incident)
    await db.flush()

    # Timeline entry
    timeline = IncidentTimeline(
        incident_id=incident.id,
        author=current_user.full_name,
        action="Incident Created",
        notes="Incident manually created in CyberGuard SOC by analyst."
    )
    db.add(timeline)

    # Audit
    audit = AuditLog(
        organization_id=current_user.organization_id,
        user_email=current_user.email,
        action="INCIDENT_CREATED",
        resource_type="Incident",
        resource_id=str(incident.id),
        details=f"Created incident {code}: {req.title}"
    )
    db.add(audit)
    await db.commit()
    await db.refresh(incident)

    await trigger_webhook("incident.created", current_user.organization_id, {
        "incident_id": incident.id,
        "incident_code": incident.incident_code,
        "title": incident.title,
        "severity": incident.severity.value if hasattr(incident.severity, "value") else str(incident.severity),
        "status": incident.status.value if hasattr(incident.status, "value") else str(incident.status),
        "created_at": incident.created_at.isoformat() if incident.created_at else None
    })

    return incident
@router.get("/{incident_id}")
async def get_incident(
    incident_id: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    res = await db.execute(
        select(Incident)
        .where(Incident.id == incident_id)
        .where(Incident.organization_id == current_user.organization_id)
    )
    incident = res.scalars().first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    timeline_res = await db.execute(
        select(IncidentTimeline)
        .where(IncidentTimeline.incident_id == incident.id)
        .order_by(IncidentTimeline.timestamp.asc())
    )
    timeline = timeline_res.scalars().all()

    return {
        "incident": incident,
        "timeline": timeline
    }

@router.patch("/{incident_id}")
async def update_incident(
    incident_id: int,
    req: IncidentUpdate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    res = await db.execute(
        select(Incident)
        .where(Incident.id == incident_id)
        .where(Incident.organization_id == current_user.organization_id)
    )
    incident = res.scalars().first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    if req.status is not None:
        incident.status = req.status
    if req.severity is not None:
        incident.severity = req.severity
    if req.assigned_to is not None:
        incident.assigned_to = req.assigned_to
    if req.resolution_summary is not None:
        incident.resolution_summary = req.resolution_summary

    incident.updated_at = utc_now()

    if req.timeline_action or req.timeline_notes:
        timeline = IncidentTimeline(
            incident_id=incident.id,
            author=current_user.full_name,
            action=req.timeline_action or "Status Update",
            notes=req.timeline_notes or f"Updated status to {incident.status.value}"
        )
        db.add(timeline)

    await db.commit()
    await db.refresh(incident)

    if req.status in [IncidentStatus.RESOLVED, IncidentStatus.CLOSED]:
        await trigger_webhook("incident.resolved", current_user.organization_id, {
            "incident_id": incident.id,
            "incident_code": incident.incident_code,
            "title": incident.title,
            "status": incident.status.value if hasattr(incident.status, "value") else str(incident.status),
            "resolved_at": utc_now().isoformat()
        })

    return incident