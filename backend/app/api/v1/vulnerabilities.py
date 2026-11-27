from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import List, Optional
from datetime import datetime, timezone

from app.core.database import get_db
from app.api.deps import get_current_user
from app.models.entities import User, Vulnerability, VulnStatus, SeverityLevel, AuditLog
from app.schemas.all_schemas import VulnerabilityCreate, VulnerabilityUpdate

def utc_now():
    return datetime.now(timezone.utc)

router = APIRouter()

@router.get("/")
async def list_vulnerabilities(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    query = select(Vulnerability).where(Vulnerability.organization_id == current_user.organization_id)
    if status and status in [s.value for s in VulnStatus]:
        query = query.where(Vulnerability.status == VulnStatus(status))
    if severity and severity in [s.value for s in SeverityLevel]:
        query = query.where(Vulnerability.severity == SeverityLevel(severity))

    res = await db.execute(query.order_by(Vulnerability.created_at.desc()))
    vulns = res.scalars().all()
    return vulns

@router.post("/")
async def create_vulnerability(
    req: VulnerabilityCreate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    vuln = Vulnerability(
        organization_id=current_user.organization_id,
        asset_id=req.asset_id,
        cve_id=req.cve_id,
        title=req.title,
        description=req.description,
        cvss_score=req.cvss_score,
        severity=req.severity,
        affected_software=req.affected_software,
        remediation=req.remediation,
        assigned_to=req.assigned_to or current_user.full_name,
        due_date=req.due_date,
        status=VulnStatus.NEW
    )
    db.add(vuln)
    await db.commit()
    await db.refresh(vuln)
    return vuln

@router.patch("/{vuln_id}")
async def update_vulnerability(
    vuln_id: int,
    req: VulnerabilityUpdate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    res = await db.execute(
        select(Vulnerability)
        .where(Vulnerability.id == vuln_id)
        .where(Vulnerability.organization_id == current_user.organization_id)
    )
    vuln = res.scalars().first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    if req.title is not None:
        vuln.title = req.title
    if req.description is not None:
        vuln.description = req.description
    if req.cvss_score is not None:
        vuln.cvss_score = req.cvss_score
    if req.severity is not None:
        vuln.severity = req.severity
    if req.status is not None:
        vuln.status = req.status
    if req.assigned_to is not None:
        vuln.assigned_to = req.assigned_to
    if req.remediation is not None:
        vuln.remediation = req.remediation

    vuln.updated_at = utc_now()
    await db.commit()
    await db.refresh(vuln)
    return vuln
