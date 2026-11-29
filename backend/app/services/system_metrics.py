"""
CyberGuard System & Infrastructure Metrics Service
Collects real hardware telemetry (CPU, RAM, Disk), database connection stats,
Redis memory/latency, ARQ worker status, job queues, and disaster recovery status.
"""
import os
import time
import logging
from typing import Dict, Any, List
from datetime import datetime, timezone, timedelta
from sqlalchemy.future import select
from sqlalchemy import func

from app.core.database import check_db_health, AsyncSessionLocal
from app.services.cache import check_redis_health, get_redis_client
from app.models.entities import JobExecutionLog, BackupRecord

logger = logging.getLogger("CyberGuard.Metrics")

_START_TIME = time.time()


def get_uptime_seconds() -> float:
    return round(time.time() - _START_TIME, 1)


async def collect_system_metrics() -> Dict[str, Any]:
    """Collects real system, database, cache, worker, and backup metrics."""
    # 1. Hardware metrics via psutil
    hw: Dict[str, Any] = {
        "cpu": {"percent": 0.0, "cores": 1, "per_cpu": []},
        "memory": {"total_mb": 0, "used_mb": 0, "free_mb": 0, "percent": 0.0},
        "disk": {"total_gb": 0, "used_gb": 0, "free_gb": 0, "percent": 0.0},
        "process": {"pid": os.getpid(), "rss_mb": 0.0, "cpu_percent": 0.0, "threads": 1},
    }

    try:
        import psutil
        cpu_percent = psutil.cpu_percent(interval=None)
        per_cpu = psutil.cpu_percent(percpu=True)
        mem = psutil.virtual_memory()
        disk = psutil.disk_usage("/")
        proc = psutil.Process()

        hw["cpu"] = {
            "percent": cpu_percent,
            "cores": psutil.cpu_count(logical=True) or 1,
            "per_cpu": per_cpu,
        }
        hw["memory"] = {
            "total_mb": round(mem.total / (1024 * 1024), 1),
            "used_mb": round(mem.used / (1024 * 1024), 1),
            "free_mb": round(mem.available / (1024 * 1024), 1),
            "percent": mem.percent,
        }
        hw["disk"] = {
            "total_gb": round(disk.total / (1024 * 1024 * 1024), 1),
            "used_gb": round(disk.used / (1024 * 1024 * 1024), 1),
            "free_gb": round(disk.free / (1024 * 1024 * 1024), 1),
            "percent": disk.percent,
        }
        with proc.oneshot():
            hw["process"] = {
                "pid": proc.pid,
                "rss_mb": round(proc.memory_info().rss / (1024 * 1024), 1),
                "cpu_percent": proc.cpu_percent(interval=None),
                "threads": proc.num_threads(),
            }
    except Exception as e:
        logger.debug(f"psutil telemetry error: {e}")

    # 2. Database health & latency
    db_health = await check_db_health()

    # 3. Redis health & latency
    redis_health = await check_redis_health()

    # 4. Background worker, queue, and backup telemetry
    worker_stats: Dict[str, Any] = {
        "status": "ACTIVE",
        "queue_name": "cyberguard:jobs",
        "queue_length": 0,
        "failed_jobs_24h": 0,
        "recent_jobs": [],
    }

    # Redis queue length
    client = get_redis_client()
    if client:
        try:
            q_len = await client.zcard("cyberguard:jobs") or await client.llen("cyberguard:jobs") or 0
            worker_stats["queue_length"] = q_len
        except Exception:
            pass

    last_backup_info: Optional[Dict[str, Any]] = None

    async with AsyncSessionLocal() as session:
        # Failed jobs in last 24h (ensure offset-naive UTC datetime for PostgreSQL)
        cutoff_24h = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=24)
        failed_res = await session.execute(
            select(func.count(JobExecutionLog.id)).where(
                JobExecutionLog.status == "FAILED",
                JobExecutionLog.started_at > cutoff_24h
            )
        )
        worker_stats["failed_jobs_24h"] = failed_res.scalar() or 0

        # Recent 5 job logs
        recent_jobs_res = await session.execute(
            select(JobExecutionLog).order_by(JobExecutionLog.started_at.desc()).limit(5)
        )
        worker_stats["recent_jobs"] = [
            {
                "id": j.id,
                "job_name": j.job_name,
                "status": j.status,
                "started_at": j.started_at.isoformat() if j.started_at else None,
                "finished_at": j.finished_at.isoformat() if j.finished_at else None,
                "error": j.error,
            }
            for j in recent_jobs_res.scalars().all()
        ]

        # Last backup
        backup_res = await session.execute(
            select(BackupRecord).where(BackupRecord.status.in_(["COMPLETED", "VERIFIED"])).order_by(BackupRecord.created_at.desc()).limit(1)
        )
        b = backup_res.scalars().first()
        if b:
            last_backup_info = {
                "id": b.id,
                "filename": b.filename,
                "size_bytes": b.size_bytes,
                "sha256_hash": b.sha256_hash,
                "status": b.status,
                "is_verified": b.is_verified,
                "created_at": b.created_at.isoformat(),
            }

    overall_health = "HEALTHY"
    if db_health["status"] != "HEALTHY":
        overall_health = "DEGRADED"

    return {
        "status": overall_health,
        "uptime_seconds": get_uptime_seconds(),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "hardware": hw,
        "database": db_health,
        "redis": redis_health,
        "workers": worker_stats,
        "last_backup": last_backup_info,
    }
