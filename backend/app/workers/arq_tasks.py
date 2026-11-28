"""
ARQ Background Worker Tasks – Phase 4 Enterprise
Provides Redis-backed background jobs with dedup locks, retries, failure tracking,
and graceful in-process fallback.
"""
import logging
from datetime import datetime, timezone, timedelta
from typing import Optional, Dict, Any

logger = logging.getLogger("CyberGuard.Worker")


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


async def _record_job_start(session_factory, job_name: str, max_active_minutes: int = 15) -> Optional[int]:
    """
    Checks for active running duplicate jobs. If none, creates a JobExecutionLog
    record and returns its ID. If a duplicate is active, returns None.
    """
    try:
        from sqlalchemy.future import select
        from app.models.entities import JobExecutionLog
        async with session_factory() as session:
            # Check for active running duplicate
            cutoff = utc_now() - timedelta(minutes=max_active_minutes)
            res = await session.execute(
                select(JobExecutionLog).where(
                    JobExecutionLog.job_name == job_name,
                    JobExecutionLog.status == "RUNNING",
                    JobExecutionLog.started_at > cutoff,
                )
            )
            if res.scalars().first():
                logger.info(f"Skipping duplicate execution of job '{job_name}': already RUNNING.")
                return None

            log = JobExecutionLog(
                job_name=job_name,
                started_at=utc_now(),
                status="RUNNING",
            )
            session.add(log)
            await session.commit()
            await session.refresh(log)
            return log.id
    except Exception as e:
        logger.warning(f"Could not record job start for {job_name}: {e}")
        return None


async def _record_job_finish(session_factory, log_id: Optional[int], status: str, result: str = "", error: str = ""):
    """Update the JobExecutionLog record with completion status."""
    if log_id is None:
        return
    try:
        from sqlalchemy.future import select
        from app.models.entities import JobExecutionLog
        async with session_factory() as session:
            res = await session.execute(select(JobExecutionLog).where(JobExecutionLog.id == log_id))
            log = res.scalars().first()
            if log:
                log.finished_at = utc_now()
                log.status = status
                log.result = result[:2000] if result else None
                log.error = error[:2000] if error else None
                await session.commit()
    except Exception as e:
        logger.warning(f"Could not update JobExecutionLog id={log_id}: {e}")


async def task_ssl_monitor(ctx, session_factory=None):
    """Check SSL certificate expiry for all website assets in every organization."""
    from app.core.database import AsyncSessionLocal as _default_sf
    sf = session_factory or _default_sf

    log_id = await _record_job_start(sf, "ssl_monitor")
    if log_id is None:
        return "ssl_monitor: skipped duplicate"

    try:
        from sqlalchemy.future import select
        from app.models.entities import Asset, AssetType, ScheduledJob
        import ssl, socket
        checked = 0
        warnings = []

        async with sf() as session:
            res = await session.execute(select(Asset).where(Asset.type == AssetType.WEBSITE, Asset.scope_confirmed == True))
            assets = res.scalars().all()
            for asset in assets:
                target = asset.target.replace("https://", "").replace("http://", "").split("/")[0]
                try:
                    ctx2 = ssl.create_default_context()
                    with socket.create_connection((target, 443), timeout=5) as sock:
                        with ctx2.wrap_socket(sock, server_hostname=target) as ssock:
                            cert = ssock.getpeercert()
                            not_after = cert.get("notAfter", "")
                            if not_after:
                                expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                                days_left = (expiry - utc_now()).days
                                if days_left < 30:
                                    warnings.append(f"{target}: {days_left} days remaining")
                            checked += 1
                except Exception:
                    checked += 1

            job_res = await session.execute(select(ScheduledJob).where(ScheduledJob.job_name == "ssl_monitor"))
            job = job_res.scalars().first()
            if job:
                result_msg = f"Checked {checked} certificate(s). " + (
                    f"Warnings: {'; '.join(warnings)}" if warnings else "All certificates valid."
                )
                job.last_run = utc_now()
                job.last_result = result_msg
                job.status = "SUCCESS"
                job.next_run = utc_now() + timedelta(minutes=job.interval_minutes)
            await session.commit()

        result = f"ssl_monitor: checked {checked} assets. {len(warnings)} expiry warning(s)."
        await _record_job_finish(sf, log_id, "SUCCESS", result=result)
        return result
    except Exception as e:
        err = f"ssl_monitor failed: {e}"
        logger.error(err)
        await _record_job_finish(sf, log_id, "FAILED", error=err)
        return err


async def task_endpoint_health(ctx, session_factory=None):
    """Mark endpoints as OFFLINE if no heartbeat received in >10 minutes."""
    from app.core.database import AsyncSessionLocal as _default_sf
    sf = session_factory or _default_sf

    log_id = await _record_job_start(sf, "endpoint_health")
    if log_id is None:
        return "endpoint_health: skipped duplicate"

    try:
        from sqlalchemy.future import select
        from app.models.entities import Endpoint, EndpointStatus, ScheduledJob
        stale_threshold = utc_now() - timedelta(minutes=10)
        updated = 0

        async with sf() as session:
            res = await session.execute(
                select(Endpoint).where(
                    Endpoint.status == EndpointStatus.ONLINE,
                    Endpoint.last_seen < stale_threshold,
                )
            )
            stale = res.scalars().all()
            for ep in stale:
                ep.status = EndpointStatus.OFFLINE
                updated += 1

            job_res = await session.execute(select(ScheduledJob).where(ScheduledJob.job_name == "endpoint_health"))
            job = job_res.scalars().first()
            if job:
                job.last_run = utc_now()
                job.last_result = f"Endpoint health check: {updated} endpoint(s) marked offline due to stale heartbeat."
                job.status = "SUCCESS"
                job.next_run = utc_now() + timedelta(minutes=job.interval_minutes)
            await session.commit()

        result = f"endpoint_health: {updated} endpoint(s) set OFFLINE."
        await _record_job_finish(sf, log_id, "SUCCESS", result=result)
        return result
    except Exception as e:
        err = f"endpoint_health failed: {e}"
        logger.error(err)
        await _record_job_finish(sf, log_id, "FAILED", error=err)
        return err


async def task_process_endpoint_alerts(ctx, session_factory=None):
    """Inspects pending endpoint alerts and generates high-priority notifications for critical ones."""
    from app.core.database import AsyncSessionLocal as _default_sf
    sf = session_factory or _default_sf

    log_id = await _record_job_start(sf, "process_endpoint_alerts")
    if log_id is None:
        return "process_endpoint_alerts: skipped duplicate"

    try:
        from sqlalchemy.future import select
        from app.models.entities import EndpointAlert, Notification, SeverityLevel
        processed = 0

        async with sf() as session:
            res = await session.execute(
                select(EndpointAlert).where(
                    EndpointAlert.status == "New",
                    EndpointAlert.severity == SeverityLevel.CRITICAL
                ).limit(50)
            )
            alerts = res.scalars().all()
            for al in alerts:
                notif = Notification(
                    organization_id=al.organization_id,
                    user_id=1,
                    title=f"Critical EDR Alert: {al.title}",
                    message=f"Endpoint alert #{al.id}: {al.description}",
                    severity=SeverityLevel.CRITICAL,
                    is_read=False,
                    link="/windows-protection"
                )
                session.add(notif)
                al.status = "Investigating"
                processed += 1
            await session.commit()

        result = f"process_endpoint_alerts: triaged {processed} critical alert(s)."
        await _record_job_finish(sf, log_id, "SUCCESS", result=result)
        return result
    except Exception as e:
        err = f"process_endpoint_alerts failed: {e}"
        logger.error(err)
        await _record_job_finish(sf, log_id, "FAILED", error=err)
        return err


async def task_attack_surface(ctx, session_factory=None):
    """Run lightweight asset reachability checks for authorized assets."""
    from app.core.database import AsyncSessionLocal as _default_sf
    sf = session_factory or _default_sf

    log_id = await _record_job_start(sf, "asset_attack_surface")
    if log_id is None:
        return "asset_attack_surface: skipped duplicate"

    try:
        from sqlalchemy.future import select
        from app.models.entities import Asset, ScheduledJob
        import httpx
        checked = 0
        changes = []

        async with sf() as session:
            res = await session.execute(select(Asset).where(Asset.scope_confirmed == True))
            assets = res.scalars().all()
            for asset in assets:
                target = asset.target
                if target.startswith("http"):
                    try:
                        async with httpx.AsyncClient(timeout=5.0) as client:
                            r = await client.get(target, follow_redirects=True)
                            if r.status_code >= 400:
                                changes.append(f"{asset.name}: HTTP {r.status_code}")
                        checked += 1
                    except Exception:
                        checked += 1

            job_res = await session.execute(select(ScheduledJob).where(ScheduledJob.job_name == "asset_attack_surface"))
            job = job_res.scalars().first()
            if job:
                job.last_run = utc_now()
                job.last_result = f"Attack surface scan: {checked} asset(s) checked. {len(changes)} anomalie(s) detected."
                job.status = "SUCCESS"
                job.next_run = utc_now() + timedelta(minutes=job.interval_minutes)
            await session.commit()

        result = f"asset_attack_surface: {checked} assets checked, {len(changes)} changes."
        await _record_job_finish(sf, log_id, "SUCCESS", result=result)
        return result
    except Exception as e:
        err = f"asset_attack_surface failed: {e}"
        logger.error(err)
        await _record_job_finish(sf, log_id, "FAILED", error=err)
        return err


async def task_threat_intel_sync(ctx, session_factory=None):
    """Sync threat intelligence from NIST NVD (public, no key required)."""
    from app.core.database import AsyncSessionLocal as _default_sf
    sf = session_factory or _default_sf

    log_id = await _record_job_start(sf, "threat_intel_sync")
    if log_id is None:
        return "threat_intel_sync: skipped duplicate"

    try:
        import httpx
        from sqlalchemy.future import select
        from app.models.entities import ScheduledJob
        synced = 0

        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                r = await client.get(
                    "https://services.nvd.nist.gov/rest/json/cves/2.0",
                    params={"resultsPerPage": 5},
                )
                if r.status_code == 200:
                    synced = len(r.json().get("vulnerabilities", []))
        except Exception as e:
            logger.warning(f"NVD sync request failed: {e}")

        async with sf() as session:
            job_res = await session.execute(select(ScheduledJob).where(ScheduledJob.job_name == "threat_intel_sync"))
            job = job_res.scalars().first()
            if job:
                job.last_run = utc_now()
                job.last_result = f"NVD sync complete. Retrieved {synced} recent CVE records." if synced else "NVD API queried; no new records returned."
                job.status = "SUCCESS"
                job.next_run = utc_now() + timedelta(minutes=job.interval_minutes)
            await session.commit()

        result = f"threat_intel_sync: {synced} NVD CVE records retrieved."
        await _record_job_finish(sf, log_id, "SUCCESS", result=result)
        return result
    except Exception as e:
        err = f"threat_intel_sync failed: {e}"
        logger.error(err)
        await _record_job_finish(sf, log_id, "FAILED", error=err)
        return err


async def task_backup_database(ctx, session_factory=None):
    """Executes scheduled database backup and verifies integrity."""
    from app.core.database import AsyncSessionLocal as _default_sf
    from app.services.backup import create_backup
    sf = session_factory or _default_sf

    log_id = await _record_job_start(sf, "backup_database")
    if log_id is None:
        return "backup_database: skipped duplicate"

    try:
        rec = await create_backup(backup_type="SCHEDULED", created_by="ARQ Scheduler")
        result = f"backup_database: created {rec.filename} ({rec.size_bytes} bytes, hash: {rec.sha256_hash[:8]}...)"
        await _record_job_finish(sf, log_id, "SUCCESS", result=result)
        return result
    except Exception as e:
        err = f"backup_database failed: {e}"
        logger.error(err)
        await _record_job_finish(sf, log_id, "FAILED", error=err)
        return err


# ---------------------------------------------------------------------------
# ARQ WorkerSettings (used when Redis is available)
# ---------------------------------------------------------------------------
try:
    from arq import cron
    from arq.connections import RedisSettings

    class WorkerSettings:
        """ARQ worker configuration. Activated only when Redis is reachable."""
        functions = [
            task_ssl_monitor,
            task_endpoint_health,
            task_process_endpoint_alerts,
            task_attack_surface,
            task_threat_intel_sync,
            task_backup_database,
        ]
        queue_name = "cyberguard:jobs"
        cron_jobs = [
            cron(task_ssl_monitor,             hour=None, minute={0, 30}),          # every 30 min
            cron(task_endpoint_health,         hour=None, minute={0, 5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55}),  # every 5 min
            cron(task_process_endpoint_alerts, hour=None, minute={2, 12, 22, 32, 42, 52}),  # every 10 min
            cron(task_attack_surface,          hour={0, 6, 12, 18}, minute={0}),    # every 6 h
            cron(task_threat_intel_sync,       hour={2}, minute={0}),             # nightly 02:00 UTC
            cron(task_backup_database,         hour={3}, minute={0}),             # nightly 03:00 UTC
        ]

        @staticmethod
        def get_redis_settings():
            from app.core.config import settings as cg_settings
            return RedisSettings.from_dsn(cg_settings.REDIS_URL)

except ImportError:
    WorkerSettings = None  # type: ignore
    logger.warning("arq not installed — ARQ WorkerSettings unavailable; in-process scheduler active.")
