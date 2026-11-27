from fastapi import APIRouter, Depends, HTTPException, Body, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

from app.core.database import get_db
from app.api.deps import get_current_user
from app.models.entities import User, ThreatHunt, HuntingCorrelation, AuditLog
from app.services.threat_hunting import ThreatHuntingService

def utc_now():
    return datetime.now(timezone.utc)

router = APIRouter()

@router.get("/hunts")
async def list_threat_hunts(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Lists all active and completed threat hunting investigations for the organization."""
    res = await db.execute(
        select(ThreatHunt)
        .where(ThreatHunt.organization_id == current_user.organization_id)
        .order_by(ThreatHunt.created_at.desc())
    )
    hunts = res.scalars().all()
    return [
        {
            "id": h.id,
            "title": h.title,
            "hypothesis": h.hypothesis,
            "status": h.status,
            "target_type": h.target_type,
            "confidence": h.confidence,
            "findings_count": h.findings_count,
            "summary": h.summary,
            "created_by": h.created_by,
            "created_at": h.created_at.isoformat(),
            "updated_at": h.updated_at.isoformat() if h.updated_at else None
        }
        for h in hunts
    ]

@router.post("/hunts")
async def create_threat_hunt(
    payload: Dict[str, Any] = Body(...),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    Creates a new threat hunting investigation and triggers the correlation engine
    across process telemetry, logs, failed logins, DNS, firewall, and IOC feeds.
    """
    title = payload.get("title", "").strip()
    hypothesis = payload.get("hypothesis", "").strip()
    target_entity = payload.get("target_entity", "").strip()

    if not title or not hypothesis:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Investigation title and hunting hypothesis are required."
        )

    result = await ThreatHuntingService.run_correlation_hunt(
        db=db,
        organization_id=current_user.organization_id,
        hypothesis=hypothesis,
        title=title,
        target_entity=target_entity
    )

    audit = AuditLog(
        organization_id=current_user.organization_id,
        user_email=current_user.email,
        action="THREAT_HUNT_CREATED",
        resource_type="ThreatHunt",
        resource_id=str(result["hunt_id"]),
        details=f"Threat hunt '{title}' launched. {result['findings_count']} correlated events found."
    )
    db.add(audit)
    await db.commit()

    return result

@router.get("/hunts/{hunt_id}")
async def get_threat_hunt_details(
    hunt_id: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Retrieves full hunt investigation details, timeline events, and correlation graph."""
    res = await db.execute(
        select(ThreatHunt)
        .where(ThreatHunt.id == hunt_id, ThreatHunt.organization_id == current_user.organization_id)
    )
    hunt = res.scalars().first()
    if not hunt:
        raise HTTPException(status_code=404, detail="Threat hunt investigation not found.")

    corr_res = await db.execute(
        select(HuntingCorrelation)
        .where(HuntingCorrelation.hunt_id == hunt.id)
        .order_by(HuntingCorrelation.timestamp.desc())
    )
    correlations = corr_res.scalars().all()

    timeline = []
    relationships = []
    for c in correlations:
        timeline.append({
            "id": c.id,
            "event_category": c.event_category,
            "entity_key": c.entity_key,
            "entity_value": c.entity_value,
            "evidence": c.evidence,
            "confidence_level": c.confidence_level,
            "confidence_score": c.confidence_score,
            "relationships": c.relationships or [],
            "timestamp": c.timestamp.isoformat()
        })
        for r in (c.relationships or []):
            if isinstance(r, dict) and "target" in r:
                relationships.append({
                    "source": c.entity_key,
                    "target": r["target"],
                    "relation": r.get("type", "RELATED_TO")
                })

    return {
        "id": hunt.id,
        "title": hunt.title,
        "hypothesis": hunt.hypothesis,
        "status": hunt.status,
        "target_type": hunt.target_type,
        "confidence": hunt.confidence,
        "findings_count": hunt.findings_count,
        "summary": hunt.summary,
        "created_by": hunt.created_by,
        "created_at": hunt.created_at.isoformat(),
        "timeline": timeline,
        "graph_relationships": relationships
    }

@router.patch("/hunts/{hunt_id}")
async def update_threat_hunt_status(
    hunt_id: int,
    payload: Dict[str, Any] = Body(...),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Updates hunt status (ACTIVE, COMPLETED, ARCHIVED) and resolution notes."""
    res = await db.execute(
        select(ThreatHunt)
        .where(ThreatHunt.id == hunt_id, ThreatHunt.organization_id == current_user.organization_id)
    )
    hunt = res.scalars().first()
    if not hunt:
        raise HTTPException(status_code=404, detail="Threat hunt not found.")

    if "status" in payload:
        hunt.status = str(payload["status"]).upper()
    if "summary" in payload:
        hunt.summary = str(payload["summary"]).strip()
    hunt.updated_at = utc_now()

    await db.commit()
    return {"success": True, "id": hunt.id, "status": hunt.status}

@router.post("/correlate")
async def run_live_correlation(
    payload: Dict[str, Any] = Body(...),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Runs a correlation sweep without persisting as a saved hunt."""
    target_entity = payload.get("target_entity", "").strip()
    hypothesis = payload.get("hypothesis", "Live on-demand correlation sweep").strip()
    title = f"On-Demand Sweep: {target_entity or 'Broad Telemetry'}"

    result = await ThreatHuntingService.run_correlation_hunt(
        db=db,
        organization_id=current_user.organization_id,
        hypothesis=hypothesis,
        title=title,
        target_entity=target_entity
    )
    return result
