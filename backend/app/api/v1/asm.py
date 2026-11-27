from fastapi import APIRouter, Depends, HTTPException, Body, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

from app.core.database import get_db
from app.api.deps import get_current_user
from app.models.entities import User, Asset, AssetType, AssetChangeLog, AuditLog
from app.services.attack_surface import AttackSurfaceService
from app.core.security import validate_target_url

def utc_now():
    return datetime.now(timezone.utc)

router = APIRouter()

@router.get("/inventory")
async def list_attack_surface_inventory(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Returns complete asset inventory with criticality, exposure score, services, and certificate health."""
    res = await db.execute(
        select(Asset)
        .where(Asset.organization_id == current_user.organization_id)
        .order_by(Asset.exposure_score.desc(), Asset.created_at.desc())
    )
    assets = res.scalars().all()
    return [
        {
            "id": a.id,
            "name": a.name,
            "type": a.type.value,
            "target": a.target,
            "criticality": a.criticality or "Medium",
            "exposure_score": a.exposure_score or 0.0,
            "risk_score": a.risk_score or 0.0,
            "discovered_services": a.discovered_services or [],
            "certificate_info": a.certificate_info or {},
            "scope_confirmed": a.scope_confirmed,
            "authorized_by": a.authorized_by,
            "last_scanned": a.last_scanned.isoformat() if a.last_scanned else None,
            "created_at": a.created_at.isoformat()
        }
        for a in assets
    ]

@router.post("/assets")
async def register_asm_asset(
    payload: Dict[str, Any] = Body(...),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Registers an asset into the ASM inventory with authorized scope and criticality classification."""
    name = payload.get("name", "").strip()
    target = payload.get("target", "").strip()
    asset_type_str = payload.get("type", "website").lower()
    criticality = payload.get("criticality", "Medium")
    scope_confirmed = payload.get("scope_confirmed", False)

    if not scope_confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Active attack surface management requires explicit confirmation of scope ownership."
        )

    # Validate SSRF
    is_valid, msg, _ = validate_target_url(
        target if "://" in target else f"http://{target}",
        allow_private=(asset_type_str in ["network", "endpoint"])
    )
    if not is_valid:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=msg)

    asset_type = AssetType(asset_type_str) if asset_type_str in [t.value for t in AssetType] else AssetType.WEBSITE

    asset = Asset(
        organization_id=current_user.organization_id,
        name=name,
        type=asset_type,
        target=target,
        criticality=criticality,
        exposure_score=15.0,
        scope_confirmed=True,
        authorized_by=current_user.email
    )
    db.add(asset)
    await db.commit()
    await db.refresh(asset)

    # Run initial discovery
    discovery_result = await AttackSurfaceService.analyze_asset_surface(db, asset)

    return {
        "success": True,
        "asset": {
            "id": asset.id,
            "name": asset.name,
            "target": asset.target,
            "criticality": asset.criticality,
            "exposure_score": asset.exposure_score,
            "discovered_services": asset.discovered_services,
            "certificate_info": asset.certificate_info
        },
        "discovery": discovery_result
    }

@router.post("/discover/{asset_id}")
async def run_asset_discovery(
    asset_id: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Executes safe surface discovery and change detection for a specific authorized asset."""
    res = await db.execute(
        select(Asset).where(Asset.id == asset_id, Asset.organization_id == current_user.organization_id)
    )
    asset = res.scalars().first()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found or unauthorized.")

    result = await AttackSurfaceService.analyze_asset_surface(db, asset)
    return result

@router.get("/changes")
async def get_asset_change_logs(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Retrieves chronological change detection logs across all monitored assets."""
    res = await db.execute(
        select(AssetChangeLog)
        .where(AssetChangeLog.organization_id == current_user.organization_id)
        .order_by(AssetChangeLog.detected_at.desc())
        .limit(50)
    )
    logs = res.scalars().all()
    return [
        {
            "id": l.id,
            "asset_id": l.asset_id,
            "change_type": l.change_type,
            "old_value": l.old_value,
            "new_value": l.new_value,
            "risk_impact": l.risk_impact,
            "detected_at": l.detected_at.isoformat()
        }
        for l in logs
    ]

@router.get("/exposure-summary")
async def get_exposure_summary(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Aggregates high-level attack surface posture metrics."""
    res = await db.execute(
        select(Asset).where(Asset.organization_id == current_user.organization_id)
    )
    assets = res.scalars().all()

    total_assets = len(assets)
    high_exposure_count = sum(1 for a in assets if (a.exposure_score or 0) >= 50.0)
    mission_critical_count = sum(1 for a in assets if a.criticality == "Mission-Critical")
    avg_exposure = round(sum((a.exposure_score or 0) for a in assets) / max(1, total_assets), 1)

    changes_res = await db.execute(
        select(AssetChangeLog).where(AssetChangeLog.organization_id == current_user.organization_id)
    )
    changes = changes_res.scalars().all()

    return {
        "total_assets": total_assets,
        "high_exposure_count": high_exposure_count,
        "mission_critical_count": mission_critical_count,
        "average_exposure_score": avg_exposure,
        "total_changes_detected": len(changes)
    }
