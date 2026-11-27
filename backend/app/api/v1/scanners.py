from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import List, Optional
from datetime import datetime, timezone

from app.core.database import get_db
from app.api.deps import get_current_user
from app.models.entities import (
    User, Asset, AssetType, Scan, ScanType, ScanStatus, 
    ScanFinding, SeverityLevel, AuditLog
)
from app.schemas.all_schemas import (
    ScanRequest, ScanResponse, AssetCreate, AssetResponse
)
from app.services.scanners import (
    WebsiteScannerService, DomainIntelligenceService, IPIntelligenceService
)

def utc_now():
    return datetime.now(timezone.utc)

router = APIRouter()

# --- Assets Inventory ---
@router.get("/assets", response_model=List[AssetResponse])
async def list_assets(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    res = await db.execute(
        select(Asset).where(Asset.organization_id == current_user.organization_id).order_by(Asset.created_at.desc())
    )
    return res.scalars().all()

@router.post("/assets", response_model=AssetResponse)
async def create_asset(
    req: AssetCreate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    asset_type = AssetType(req.type) if req.type in [t.value for t in AssetType] else AssetType.WEBSITE
    asset = Asset(
        organization_id=current_user.organization_id,
        name=req.name,
        type=asset_type,
        target=req.target,
        scope_confirmed=req.scope_confirmed,
        authorized_by=current_user.full_name
    )
    db.add(asset)
    await db.commit()
    await db.refresh(asset)
    return asset

# --- Website Scanner ---
@router.post("/website/scan")
async def trigger_website_scan(
    req: ScanRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    if not req.authorization_confirmed:
        raise HTTPException(
            status_code=400,
            detail="Active security scanning requires explicit confirmation of authorization and ownership."
        )

    # Execute safe assessment
    scan_result = await WebsiteScannerService.run_scan(req.target)
    if not scan_result.get("success"):
        raise HTTPException(status_code=400, detail=scan_result.get("error"))

    # Record scan in database
    db_scan = Scan(
        organization_id=current_user.organization_id,
        asset_id=req.asset_id,
        scan_type=ScanType.WEBSITE,
        target=req.target,
        status=ScanStatus.COMPLETED,
        score=scan_result["score"],
        summary=f"Discovered {len(scan_result['findings'])} security findings across TLS, headers, and disclosures.",
        raw_results=scan_result,
        completed_at=utc_now()
    )
    db.add(db_scan)
    await db.flush()

    # Record findings
    for f in scan_result["findings"]:
        finding = ScanFinding(
            scan_id=db_scan.id,
            title=f["title"],
            severity=f["severity"],
            affected_item=f["affected_item"],
            evidence=f.get("evidence"),
            explanation=f.get("explanation"),
            risk=f.get("risk"),
            remediation=f.get("remediation")
        )
        db.add(finding)

    # Log audit
    audit = AuditLog(
        organization_id=current_user.organization_id,
        user_email=current_user.email,
        action="WEBSITE_SECURITY_SCAN",
        resource_type="Scan",
        resource_id=str(db_scan.id),
        details=f"Authorized security scan completed for target {req.target} with score {scan_result['score']}"
    )
    db.add(audit)
    await db.commit()

    return {
        "scan_id": db_scan.id,
        "target": req.target,
        "score": scan_result["score"],
        "resolved_ip": scan_result.get("resolved_ip"),
        "tls_info": scan_result.get("tls_info"),
        "findings": scan_result["findings"]
    }

@router.get("/website/history")
async def get_scan_history(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    res = await db.execute(
        select(Scan)
        .where(Scan.organization_id == current_user.organization_id)
        .order_by(Scan.started_at.desc())
        .limit(20)
    )
    scans = res.scalars().all()
    results = []
    for s in scans:
        findings_res = await db.execute(select(ScanFinding).where(ScanFinding.scan_id == s.id))
        findings = findings_res.scalars().all()
        results.append({
            "id": s.id,
            "target": s.target,
            "scan_type": s.scan_type.value,
            "status": s.status.value,
            "score": s.score,
            "summary": s.summary,
            "started_at": s.started_at.isoformat(),
            "completed_at": s.completed_at.isoformat() if s.completed_at else None,
            "findings_count": len(findings)
        })
    return results

# --- IP Intelligence ---
@router.get("/ip/lookup")
async def lookup_ip(
    ip: str = Query(..., description="Target IPv4 or IPv6 address"),
    current_user: User = Depends(get_current_user)
):
    res = await IPIntelligenceService.analyze_ip(ip)
    if not res.get("success"):
        raise HTTPException(status_code=400, detail=res.get("error"))
    return res

# --- Domain Intelligence ---
@router.get("/domain/lookup")
async def lookup_domain(
    domain: str = Query(..., description="Target domain name"),
    current_user: User = Depends(get_current_user)
):
    res = await DomainIntelligenceService.analyze_domain(domain)
    return res

# --- SSL Certificate Monitor ---
@router.get("/ssl/check")
async def check_ssl(
    domain: str = Query(..., description="Domain to verify SSL/TLS certificate for"),
    current_user: User = Depends(get_current_user)
):
    scan_res = await WebsiteScannerService.run_scan(domain)
    return {
        "domain": domain,
        "resolved_ip": scan_res.get("resolved_ip"),
        "tls_info": scan_res.get("tls_info"),
        "certificate_score": scan_res.get("score"),
        "findings": [f for f in scan_res.get("findings", []) if "TLS" in f["title"] or "Certificate" in f["title"]]
    }
