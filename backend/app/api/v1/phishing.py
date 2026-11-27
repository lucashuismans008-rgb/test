from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from datetime import datetime, timezone

from app.core.database import get_db
from app.api.deps import get_current_user
from app.models.entities import User, PhishingScan, SeverityLevel
from app.schemas.all_schemas import PhishingRequest
from app.services.phishing import PhishingDetectorService

def utc_now():
    return datetime.now(timezone.utc)

router = APIRouter()

@router.post("/analyze")
async def analyze_phishing_target(
    req: PhishingRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    if req.target_type == "url":
        res = PhishingDetectorService.analyze_url(req.content)
    elif req.target_type in ["email", "text"]:
        res = PhishingDetectorService.analyze_email(req.content)
    else:
        res = PhishingDetectorService.analyze_url(req.content)

    scan = PhishingScan(
        organization_id=current_user.organization_id,
        target_type=req.target_type,
        content=req.content[:500],
        risk_score=res["risk_score"],
        risk_level=res["risk_level"],
        findings=res
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)

    return {
        "id": scan.id,
        "analysis": res
    }

@router.get("/history")
async def get_phishing_history(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    res = await db.execute(
        select(PhishingScan)
        .where(PhishingScan.organization_id == current_user.organization_id)
        .order_by(PhishingScan.created_at.desc())
        .limit(20)
    )
    return res.scalars().all()
