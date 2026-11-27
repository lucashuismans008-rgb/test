"""
Unified Incident Correlation API – Phase 6
Cross-module correlated security incident management.
"""
from __future__ import annotations

import logging
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.api.deps import get_current_user, require_roles
from app.models.entities import CorrelatedIncident, SeverityLevel, User, UserRole
from app.services.incident_correlator import correlate_all_sources

logger = logging.getLogger("CyberGuard.API.UnifiedIncidents")
router = APIRouter()


def _require_admin(current_user: User = Depends(get_current_user)):
    if current_user.role not in [UserRole.OWNER, UserRole.ADMIN]:
        raise HTTPException(status_code=403, detail="Admin role required")
    return current_user


def _incident_to_dict(ci: CorrelatedIncident) -> Dict:
    return {
        "id":                  ci.id,
        "title":               ci.title,
        "severity":            ci.severity.value if hasattr(ci.severity, "value") else ci.severity,
        "status":              ci.status,
        "source_modules":      ci.source_modules,
        "source_event_ids":    ci.source_event_ids,
        "related_endpoints":   ci.related_endpoints,
        "related_ips":         ci.related_ips,
        "related_users":       ci.related_users,
        "evidence_summary":    ci.evidence_summary,
        "confidence_score":    ci.confidence_score,
        "recommended_response": ci.recommended_response,
        "mitre_techniques":    ci.mitre_techniques,
        "assigned_to":         ci.assigned_to,
        "created_at":          ci.created_at.isoformat() if ci.created_at else None,
        "updated_at":          ci.updated_at.isoformat() if ci.updated_at else None,
    }


@router.get("/", summary="List correlated incidents")
async def list_correlated_incidents(
    status: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    source_module: Optional[str] = Query(None),
    limit: int = Query(100, le=500),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    q = select(CorrelatedIncident).where(
        CorrelatedIncident.organization_id == current_user.organization_id
    ).order_by(CorrelatedIncident.created_at.desc()).limit(limit)

    if status:
        q = q.where(CorrelatedIncident.status == status.upper())
    if severity:
        try:
            q = q.where(CorrelatedIncident.severity == SeverityLevel(severity.upper()))
        except ValueError:
            pass

    result = await db.execute(q)
    incidents = result.scalars().all()

    if source_module:
        sm = source_module.upper()
        incidents = [i for i in incidents if sm in (i.source_modules or [])]

    return [_incident_to_dict(ci) for ci in incidents]


@router.get("/stats", summary="MTTR and incident statistics")
async def get_unified_stats(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(CorrelatedIncident).where(
            CorrelatedIncident.organization_id == current_user.organization_id
        )
    )
    all_ci = result.scalars().all()

    sev_counts: Dict[str, int] = {}
    module_counts: Dict[str, int] = {}
    status_counts: Dict[str, int] = {}

    for ci in all_ci:
        sv = ci.severity.value if hasattr(ci.severity, "value") else str(ci.severity)
        sev_counts[sv] = sev_counts.get(sv, 0) + 1
        status_counts[ci.status] = status_counts.get(ci.status, 0) + 1
        for m in (ci.source_modules or []):
            module_counts[m] = module_counts.get(m, 0) + 1

    return {
        "total":           len(all_ci),
        "by_severity":     sev_counts,
        "by_status":       status_counts,
        "by_source_module": module_counts,
    }


@router.get("/{incident_id}", summary="Get correlated incident detail")
async def get_correlated_incident(
    incident_id: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(CorrelatedIncident).where(
            CorrelatedIncident.id == incident_id,
            CorrelatedIncident.organization_id == current_user.organization_id,
        )
    )
    ci = result.scalar_one_or_none()
    if not ci:
        raise HTTPException(status_code=404, detail="Correlated incident not found")
    return _incident_to_dict(ci)


class AssignRequest(BaseModel):
    assignee: str


@router.post("/{incident_id}/assign", summary="Assign incident to analyst")
async def assign_incident(
    incident_id: int,
    payload: AssignRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(CorrelatedIncident).where(
            CorrelatedIncident.id == incident_id,
            CorrelatedIncident.organization_id == current_user.organization_id,
        )
    )
    ci = result.scalar_one_or_none()
    if not ci:
        raise HTTPException(status_code=404, detail="Correlated incident not found")
    ci.assigned_to = payload.assignee
    ci.status = "INVESTIGATING"
    await db.commit()
    await db.refresh(ci)
    return _incident_to_dict(ci)


@router.post("/correlate", summary="Trigger full correlation scan (admin only)")
async def trigger_correlation(
    admin: User = Depends(_require_admin),
    db: AsyncSession = Depends(get_db),
):
    created = await correlate_all_sources(admin.organization_id, db)
    return {
        "correlated": True,
        "new_incidents": len(created),
        "incidents": [_incident_to_dict(ci) for ci in created],
    }
