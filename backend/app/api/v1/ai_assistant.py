from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.core.database import get_db
from app.api.deps import get_current_user
from app.models.entities import (
    User, Incident, IncidentTimeline, Vulnerability, ThreatHunt, HuntingCorrelation,
    Asset, AssetChangeLog, ResponsePlaybook, PlaybookExecution
)
from app.schemas.all_schemas import AIAssistantRequest, AIAssistantResponse
from app.services.ai_assistant import AIAssistantService

router = APIRouter()

@router.post("/query", response_model=AIAssistantResponse)
async def query_ai_assistant(
    req: AIAssistantRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    context_data = {}

    if req.context_type == "incident" and req.context_id:
        res = await db.execute(
            select(Incident)
            .where(Incident.id == req.context_id)
            .where(Incident.organization_id == current_user.organization_id)
        )
        inc = res.scalars().first()
        if inc:
            tl_res = await db.execute(
                select(IncidentTimeline).where(IncidentTimeline.incident_id == inc.id)
            )
            timeline = [{"author": t.author, "action": t.action, "notes": t.notes, "timestamp": t.timestamp.isoformat()} for t in tl_res.scalars().all()]
            context_data = {
                "incident_code": inc.incident_code,
                "title": inc.title,
                "severity": inc.severity.value,
                "description": inc.description,
                "affected_assets": inc.affected_assets,
                "evidence": inc.evidence,
                "timeline": timeline
            }
    elif req.context_type == "vulnerability" and req.context_id:
        res = await db.execute(
            select(Vulnerability)
            .where(Vulnerability.id == req.context_id)
            .where(Vulnerability.organization_id == current_user.organization_id)
        )
        vuln = res.scalars().first()
        if vuln:
            context_data = {
                "cve_id": vuln.cve_id,
                "title": vuln.title,
                "cvss_score": vuln.cvss_score,
                "affected_software": vuln.affected_software,
                "remediation": vuln.remediation
            }
    elif req.context_type == "threat_hunt":
        stmt = select(ThreatHunt).where(ThreatHunt.organization_id == current_user.organization_id)
        if req.context_id:
            stmt = stmt.where(ThreatHunt.id == req.context_id)
        res = await db.execute(stmt.order_by(ThreatHunt.created_at.desc()))
        hunt = res.scalars().first()
        if hunt:
            corr_res = await db.execute(
                select(HuntingCorrelation).where(HuntingCorrelation.hunt_id == hunt.id)
            )
            correlations = corr_res.scalars().all()
            context_data = {
                "title": hunt.title,
                "hypothesis": hunt.hypothesis,
                "confidence": hunt.confidence,
                "findings_count": hunt.findings_count,
                "status": hunt.status,
                "summary": hunt.summary,
                "correlated_entities": [f"{c.event_category}: {c.entity_key} -> {c.entity_value}" for c in correlations[:10]]
            }
    elif req.context_type == "soar":
        ex_res = await db.execute(
            select(PlaybookExecution)
            .where(PlaybookExecution.organization_id == current_user.organization_id)
            .order_by(PlaybookExecution.created_at.desc())
        )
        latest_exec = ex_res.scalars().first()
        pb_res = await db.execute(
            select(ResponsePlaybook).where(ResponsePlaybook.organization_id == current_user.organization_id)
        )
        playbooks = pb_res.scalars().all()
        context_data = {
            "playbook_name": latest_exec.playbook_name if latest_exec else (playbooks[0].name if playbooks else "Response Playbook"),
            "trigger_type": playbooks[0].trigger_type if playbooks else "GENERAL_ALERT",
            "action_type": latest_exec.action_type if latest_exec else (playbooks[0].action_type if playbooks else "NOTIFY"),
            "pending_approvals": len([p for p in [latest_exec] if p and p.status == "PENDING_APPROVAL"])
        }
    elif req.context_type == "asm":
        assets_res = await db.execute(
            select(Asset).where(Asset.organization_id == current_user.organization_id)
        )
        assets = assets_res.scalars().all()
        changes_res = await db.execute(
            select(AssetChangeLog).where(AssetChangeLog.organization_id == current_user.organization_id)
        )
        changes = changes_res.scalars().all()
        total = len(assets)
        avg_score = round(sum((a.exposure_score or 0) for a in assets) / max(1, total), 1)
        context_data = {
            "total_assets": total,
            "high_exposure_count": sum(1 for a in assets if (a.exposure_score or 0) >= 50),
            "average_exposure_score": avg_score,
            "total_changes_detected": len(changes)
        }

    ai_result = await AIAssistantService.query_assistant(
        prompt=req.prompt,
        context_type=req.context_type or "general",
        context_data=context_data
    )

    return AIAssistantResponse(
        response=ai_result["response"],
        evidence_references=ai_result["evidence_references"],
        recommended_actions=ai_result["recommended_actions"],
        requires_human_approval=ai_result["requires_human_approval"]
    )

@router.post("/investigation-report/{incident_id}")
async def generate_investigation_report(
    incident_id: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Generates a structured AI investigation report for an incident."""
    inc_res = await db.execute(
        select(Incident)
        .where(Incident.id == incident_id, Incident.organization_id == current_user.organization_id)
    )
    incident = inc_res.scalars().first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found.")

    context_data = {
        "incident_code": incident.incident_code,
        "title": incident.title,
        "severity": incident.severity.value,
        "description": incident.description,
        "affected_assets": incident.affected_assets,
        "evidence": incident.evidence
    }

    result = await AIAssistantService.query_assistant(
        prompt=f"Generate investigation report for {incident.incident_code}",
        context_type="investigation_report",
        context_data=context_data
    )
    return {
        "incident_id": incident_id,
        "incident_code": incident.incident_code,
        **result
    }

