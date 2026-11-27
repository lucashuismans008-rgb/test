"""
Background Monitoring Scheduler Router
Provides visibility and manual control over scheduled background jobs.
"""
from fastapi import APIRouter, Depends, HTTPException, Body
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import Dict, Any

from app.core.database import get_db
from app.api.deps import get_current_user, require_roles
from app.models.entities import User, UserRole, ScheduledJob, AuditLog, JobExecutionLog
from app.services.scheduler import execute_job_with_retries, JOB_RUNNERS

router = APIRouter()

JOB_DESCRIPTIONS = {
    "ssl_monitor": "Checks certificate expiry across monitored website assets and alerts if < 30 days remain.",
    "asset_attack_surface": "Executes safe port/service discovery and change detection on explicitly authorized assets.",
    "endpoint_health": "Monitors endpoint heartbeat freshness and flags stale/offline workstations.",
    "threat_intel_sync": "Refreshes threat intelligence indicators and queries NIST NVD 2.0 availability.",
}


@router.get("/jobs")
async def list_scheduled_jobs(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Lists all scheduled background monitoring jobs for this organization."""
    res = await db.execute(
        select(ScheduledJob)
        .where(ScheduledJob.organization_id == current_user.organization_id)
        .order_by(ScheduledJob.job_name)
    )
    jobs = res.scalars().all()
    return [
        {
            "id": j.id,
            "job_name": j.job_name,
            "description": JOB_DESCRIPTIONS.get(j.job_name, "Recurring CyberGuard background monitoring task."),
            "interval_minutes": j.interval_minutes,
            "status": j.status,
            "is_active": j.status != "PAUSED",
            "failure_count": j.failure_count or 0,
            "last_run": j.last_run.isoformat() if j.last_run else None,
            "next_run": j.next_run.isoformat() if j.next_run else None,
            "last_result": j.last_result
        }
        for j in jobs
    ]


@router.post("/jobs/{job_name}/run-now")
async def trigger_job_now(
    job_name: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Manually triggers an immediate run of the specified background job with duplicate protection & retries."""
    res = await db.execute(
        select(ScheduledJob).where(
            ScheduledJob.organization_id == current_user.organization_id,
            ScheduledJob.job_name == job_name
        )
    )
    job = res.scalars().first()
    if not job:
        raise HTTPException(status_code=404, detail=f"Scheduled job '{job_name}' not found.")

    if job_name not in JOB_RUNNERS:
        raise HTTPException(status_code=400, detail=f"No runner registered for job '{job_name}'.")

    try:
        result = await execute_job_with_retries(db, job, current_user.organization_id)
        db.add(AuditLog(
            organization_id=current_user.organization_id,
            user_email=current_user.email,
            action="SCHEDULER_JOB_TRIGGERED",
            resource_type="ScheduledJob",
            resource_id=str(job.id),
            details=f"Manual execution of '{job_name}': {result}"
        ))
        await db.commit()
        return {"success": True, "job_name": job_name, "status": job.status, "result": result}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Job '{job_name}' failed: {str(e)}")


@router.patch("/jobs/{job_name}")
async def update_job_config(
    job_name: str,
    payload: Dict[str, Any] = Body(...),
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN])),
    db: AsyncSession = Depends(get_db)
):
    """Updates a scheduled job's interval or active/paused state (Owner/Admin only)."""
    res = await db.execute(
        select(ScheduledJob).where(
            ScheduledJob.organization_id == current_user.organization_id,
            ScheduledJob.job_name == job_name
        )
    )
    job = res.scalars().first()
    if not job:
        raise HTTPException(status_code=404, detail=f"Scheduled job '{job_name}' not found.")

    if "interval_minutes" in payload:
        new_interval = int(payload["interval_minutes"])
        if new_interval < 5:
            raise HTTPException(status_code=400, detail="Minimum interval is 5 minutes.")
        job.interval_minutes = new_interval

    if "is_active" in payload:
        job.status = "IDLE" if bool(payload["is_active"]) else "PAUSED"

    await db.commit()
    return {
        "success": True,
        "job_name": job_name,
        "interval_minutes": job.interval_minutes,
        "status": job.status,
        "is_active": job.status != "PAUSED"
    }


@router.get("/job-history")
async def get_job_history(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    limit: int = 50,
):
    """Returns the execution history log for all background jobs."""
    res = await db.execute(
        select(JobExecutionLog)
        .order_by(JobExecutionLog.started_at.desc())
        .limit(min(limit, 200))
    )
    logs = res.scalars().all()
    return [
        {
            "id": l.id,
            "job_name": l.job_name,
            "started_at": l.started_at.isoformat() if l.started_at else None,
            "finished_at": l.finished_at.isoformat() if l.finished_at else None,
            "status": l.status,
            "result": l.result,
            "error": l.error,
        }
        for l in logs
    ]
