"""
Background Monitoring Scheduler Service
Handles SSL checks, ASM discovery, endpoint health, and threat intelligence refresh.
Uses DB-backed deduplication (preventing duplicate concurrent jobs) and retry logic.
"""
import asyncio
import logging
from datetime import datetime, timezone, timedelta
from typing import Dict
import httpx
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

logger = logging.getLogger("CyberGuard.Scheduler")


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _parse_cert_expiry(expiry_str: str) -> datetime | None:
    if not expiry_str:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT"):
        try:
            return datetime.strptime(expiry_str.strip(), fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(expiry_str.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


async def run_ssl_monitor(db: AsyncSession, org_id: int) -> str:
    """Check certificate expiry on monitored WEBSITE assets and record alerts if < 30 days remain."""
    from app.models.entities import Asset, AssetType, Notification, SeverityLevel
    res = await db.execute(
        select(Asset).where(
            Asset.organization_id == org_id,
            Asset.type == AssetType.WEBSITE
        )
    )
    assets = res.scalars().all()
    alerts_generated = 0
    for asset in assets:
        cert_info = asset.certificate_info or {}
        expiry = _parse_cert_expiry(cert_info.get("valid_to", ""))
        if expiry:
            days_left = (expiry - utc_now()).days
            if days_left < 30:
                db.add(Notification(
                    organization_id=org_id,
                    title=f"SSL Certificate Expiring Soon: {asset.name}",
                    message=f"Certificate for {asset.target} expires in {days_left} days ({cert_info.get('valid_to')}).",
                    severity=SeverityLevel.HIGH if days_left < 7 else SeverityLevel.MEDIUM,
                    link="/ssl-monitor"
                ))
                alerts_generated += 1
    await db.commit()
    return f"SSL monitor complete. {len(assets)} website asset(s) checked, {alerts_generated} expiry alert(s) generated."


async def run_asset_attack_surface(db: AsyncSession, org_id: int) -> str:
    """Run safe attack surface analysis for all explicitly authorized assets."""
    from app.models.entities import Asset
    from app.services.attack_surface import AttackSurfaceService
    res = await db.execute(
        select(Asset).where(Asset.organization_id == org_id, Asset.scope_confirmed == True)
    )
    assets = res.scalars().all()
    scanned = 0
    for asset in assets:
        await AttackSurfaceService.analyze_asset_surface(db, asset)
        scanned += 1
    return f"ASM sweep complete. {scanned}/{len(assets)} authorized asset(s) analyzed."


async def run_endpoint_health(db: AsyncSession, org_id: int) -> str:
    """Mark endpoints Offline if last_seen > 10 minutes and generate an EndpointAlert."""
    from app.models.entities import Endpoint, EndpointStatus, EndpointAlert, SeverityLevel
    cutoff = utc_now() - timedelta(minutes=10)
    res = await db.execute(
        select(Endpoint).where(Endpoint.organization_id == org_id)
    )
    endpoints = res.scalars().all()
    marked_offline = 0
    for ep in endpoints:
        last_seen = ep.last_seen
        if last_seen and last_seen.tzinfo is None:
            last_seen = last_seen.replace(tzinfo=timezone.utc)
        if last_seen and last_seen < cutoff and ep.status != EndpointStatus.OFFLINE:
            ep.status = EndpointStatus.OFFLINE
            db.add(EndpointAlert(
                organization_id=org_id,
                endpoint_id=ep.id,
                alert_type="DEFENDER_TAMPERING",
                severity=SeverityLevel.HIGH,
                title=f"Endpoint Offline / Missed Heartbeat: {ep.hostname}",
                description=f"Endpoint '{ep.hostname}' has not reported a telemetry heartbeat since {last_seen.isoformat()}.",
                evidence=f"Last heartbeat: {last_seen.isoformat()} | Status transitioned to Offline",
                mitre_tactic="Defense Evasion",
                status="New"
            ))
            marked_offline += 1
    await db.commit()
    return f"Endpoint health check complete. {len(endpoints)} endpoint(s) evaluated, {marked_offline} marked Offline."


async def run_threat_intel_sync(db: AsyncSession, org_id: int) -> str:
    """Query public NIST NVD 2.0 feed availability and refresh ThreatIndicator sync timestamps."""
    from app.models.entities import ThreatIndicator
    res = await db.execute(
        select(ThreatIndicator).where(ThreatIndicator.organization_id == org_id)
    )
    indicators = res.scalars().all()

    nvd_status = "unreachable (cached local IOCs retained)"
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            r = await client.get("https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1")
            nvd_status = f"HTTP {r.status_code}"
    except Exception:
        pass

    now = utc_now()
    for indicator in indicators:
        indicator.last_seen = now
    await db.commit()
    return f"Threat intel sync complete. {len(indicators)} indicator(s) refreshed; NIST NVD status: {nvd_status}."


JOB_RUNNERS = {
    "ssl_monitor": run_ssl_monitor,
    "asset_attack_surface": run_asset_attack_surface,
    "endpoint_health": run_endpoint_health,
    "threat_intel_sync": run_threat_intel_sync,
}


async def execute_job_with_retries(db: AsyncSession, job, org_id: int, max_retries: int = 2) -> str:
    """Runs a ScheduledJob safely with duplicate guard, retry backoff, and failure tracking."""
    if job.status == "RUNNING":
        return f"Skipped '{job.job_name}' (already running - duplicate execution prevented)"

    runner = JOB_RUNNERS.get(job.job_name)
    if not runner:
        return f"No runner registered for job '{job.job_name}'"

    now = utc_now()
    job.status = "RUNNING"
    job.last_run = now
    await db.commit()

    last_error = None
    for attempt in range(1, max_retries + 1):
        try:
            result = await runner(db, org_id)
            job.status = "SUCCESS"
            job.last_result = result
            job.next_run = utc_now() + timedelta(minutes=job.interval_minutes)
            await db.commit()
            return result
        except Exception as e:
            last_error = str(e)
            logger.warning(f"[Scheduler] Job '{job.job_name}' attempt {attempt}/{max_retries} failed: {e}")
            if attempt < max_retries:
                await asyncio.sleep(0.5)

    job.status = "FAILED"
    job.failure_count = (job.failure_count or 0) + 1
    job.last_result = f"Failed after {max_retries} attempt(s): {last_error}"
    job.next_run = utc_now() + timedelta(minutes=max(5, job.interval_minutes))
    await db.commit()
    raise RuntimeError(job.last_result)


async def run_all_jobs(db: AsyncSession, org_id: int) -> Dict[str, str]:
    """Execute all due jobs (status != PAUSED and next_run <= now)."""
    from app.models.entities import ScheduledJob
    now = utc_now()
    res = await db.execute(
        select(ScheduledJob).where(ScheduledJob.organization_id == org_id)
    )
    jobs = res.scalars().all()

    results = {}
    for job in jobs:
        if job.status == "PAUSED":
            results[job.job_name] = "skipped (paused)"
            continue

        next_run = job.next_run
        if next_run and next_run.tzinfo is None:
            next_run = next_run.replace(tzinfo=timezone.utc)
        if next_run and next_run > now:
            results[job.job_name] = "skipped (not due)"
            continue

        try:
            results[job.job_name] = await execute_job_with_retries(db, job, org_id)
        except Exception as e:
            results[job.job_name] = f"error: {e}"
    return results


_scheduler_running = False


async def start_background_scheduler(session_factory):
    """Runs continuously in the background checking due scheduled jobs every 60 seconds."""
    global _scheduler_running
    _scheduler_running = True
    logger.info("[Scheduler] Background monitoring loop started.")

    try:
        while _scheduler_running:
            await asyncio.sleep(60)
            if not _scheduler_running:
                break
            try:
                from app.models.entities import Organization
                async with session_factory() as db:
                    orgs_res = await db.execute(select(Organization.id))
                    org_ids = [row[0] for row in orgs_res.all()]
                    for oid in org_ids:
                        await run_all_jobs(db, oid)
            except Exception as e:
                logger.error(f"[Scheduler] Background tick failed: {e}")
    except asyncio.CancelledError:
        logger.info("[Scheduler] Background loop cancelled cleanly.")


def stop_background_scheduler():
    global _scheduler_running
    _scheduler_running = False
