from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import List, Dict, Any
from datetime import datetime, timezone
import os

from app.core.database import get_db
from app.core.config import settings
from app.api.deps import get_current_user
from app.models.entities import User, Report, ScanFinding, Vulnerability, Organization
from app.services.reporting import ReportingService

def utc_now():
    return datetime.now(timezone.utc)

router = APIRouter()

@router.post("/generate")
async def generate_security_report(
    report_type: str = "Executive Security Summary",
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    org_res = await db.execute(select(Organization).where(Organization.id == current_user.organization_id))
    org = org_res.scalars().first()
    org_name = org.name if org else "CyberGuard Organization"

    # Collect findings
    vulns_res = await db.execute(
        select(Vulnerability).where(Vulnerability.organization_id == current_user.organization_id).limit(15)
    )
    findings = []
    for v in vulns_res.scalars().all():
        findings.append({
            "title": v.title,
            "severity": v.severity.value,
            "affected_item": v.affected_software or v.cve_id or "System Component",
            "remediation": v.remediation
        })

    pdf_filename = ReportingService.generate_pdf_report(
        title=f"CyberGuard Security Report - {report_type}",
        report_type=report_type,
        organization_name=org_name,
        findings=findings,
        summary_text="Comprehensive defensive security posture assessment. All controls evaluated according to least privilege and defense-in-depth principles."
    )

    report = Report(
        organization_id=current_user.organization_id,
        title=f"{report_type} ({utc_now().strftime('%Y-%m-%d')})",
        report_type=report_type,
        format="PDF",
        file_path=pdf_filename,
        summary=f"Generated report with {len(findings)} assessed vulnerabilities and security findings.",
        generated_by=current_user.full_name
    )
    db.add(report)
    await db.commit()
    await db.refresh(report)

    return {
        "report_id": report.id,
        "title": report.title,
        "file_name": pdf_filename,
        "download_url": f"/api/v1/reports/download/{pdf_filename}"
    }

@router.get("/")
async def list_reports(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    res = await db.execute(
        select(Report)
        .where(Report.organization_id == current_user.organization_id)
        .order_by(Report.created_at.desc())
    )
    return res.scalars().all()

@router.get("/download/{filename}")
async def download_report_file(
    filename: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    safe_filename = os.path.basename(filename)

    # Tenant isolation validation: verify the file belongs to current user's organization
    rep_res = await db.execute(
        select(Report).where(
            Report.file_path == safe_filename,
            Report.organization_id == current_user.organization_id
        )
    )
    if not rep_res.scalars().first():
        raise HTTPException(status_code=404, detail="Report file not found or unauthorized for this organization.")

    path = os.path.join(settings.REPORTS_DIR, safe_filename)
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="Report file not found on disk")
    return FileResponse(path, media_type="application/pdf", filename=safe_filename)

@router.get("/export/csv")
async def export_vulnerabilities_csv(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    res = await db.execute(
        select(Vulnerability).where(Vulnerability.organization_id == current_user.organization_id)
    )
    vulns = res.scalars().all()

    headers = ["CVE ID", "Title", "Severity", "CVSS", "Status", "Affected Software", "Remediation"]
    rows = [
        [v.cve_id or "N/A", v.title, v.severity.value, v.cvss_score, v.status.value, v.affected_software or "N/A", v.remediation or "N/A"]
        for v in vulns
    ]

    csv_data = ReportingService.generate_csv_export(headers, rows)
    return Response(
        content=csv_data,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=vulnerabilities_export.csv"}
    )
